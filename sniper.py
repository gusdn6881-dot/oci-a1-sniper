#!/usr/bin/env python3
"""Oracle Cloud Always Free VM.Standard.A1.Flex (2 OCPU / 12 GB) capacity sniper.

All credentials and identifiers are supplied via environment variables
(GitHub Actions secrets). Nothing sensitive is stored in this repository.

Exit codes:
  0  - loop finished without reaching the target (time budget used up)
  1  - fatal error (bad credentials/request, quota, unexpected API response)
  42 - target number of A1.Flex instances reached/created (workflow disables itself)

The workflow treats every exit code other than 42 as "keep going" and chains the
next run via workflow_dispatch, so a single run lasts up to ~340 minutes and the
next one starts the moment it ends.
"""

import base64
import email.utils
import hashlib
import http.client
import json
import os
import random
import re
import sys
import time
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

OCI_REGION = os.environ.get("OCI_REGION", "ap-osaka-1")
OCI_TENANCY = os.environ["OCI_TENANCY"]
OCI_USER = os.environ["OCI_USER"]
OCI_FINGERPRINT = os.environ["OCI_FINGERPRINT"]
OCI_KEY_PEM = os.environ["OCI_KEY_PEM"].replace("\\n", "\n")
OCI_AD = os.environ["OCI_AD"]
OCI_SUBNET_ID = os.environ["OCI_SUBNET_ID"]
OCI_IMAGE_ID = os.environ["OCI_IMAGE_ID"]
OCI_SSH_PUB = os.environ["OCI_SSH_PUB"].strip()

OCI_HOST = f"iaas.{OCI_REGION}.oraclecloud.com"
OCI_BASE = f"https://{OCI_HOST}/20160918"

SHAPE = "VM.Standard.A1.Flex"
OCPUS = 2.0
MEMORY_IN_GBS = 12.0
# Target is a single 2 OCPU / 12 GB A1 instance (changed from 2 on 2026-12-25).
TARGET_COUNT = 1
NAME_PREFIX = "oracle-a1-2c12g"
# Boot volume size in GBs (OCI InstanceSourceViaImageDetails.bootVolumeSizeInGBs,
# min 50 / max 32768). Requested 100 GB on 2026-12-26: Always Free total storage
# is 200 GB, so one 100 GB boot volume uses half of the limit.
BOOT_VOLUME_SIZE_IN_GBS = 100

# 340 minutes (20,400 s) — leaves ~10 minutes of headroom inside the workflow's
# timeout-minutes: 350 (GitHub's hard limit for a hosted job is 6 hours / 360 min).
MAX_SECONDS = int(os.environ.get("SNIPER_MAX_SECONDS") or (340 * 60))
# 90s between attempts (was 120s; 60s caused frequent tenant HTTP 429s).
# A 90s test on 2026-12-25 gave 7 consecutive "Out of capacity" checks at ~92s
# spacing with no 429, vs ~122s per check at the previous 120s setting.
# A 75s test on 2026-12-25 evening hit HTTP 429 (TooManyRequests) on every other
# attempt (3 of 5 after #1), so effective capacity checks fell to ~258s apart.
# Reverted to 90s.
ATTEMPT_INTERVAL = int(os.environ.get("SNIPER_ATTEMPT_INTERVAL", "90"))
RATE_LIMIT_SLEEP = 180
# Jitter keeps waits from landing on a fixed beat: Out of capacity waits
# 90-98s (never below the measured 90s safe floor), 429 waits 180-195s.
CAPACITY_JITTER_MAX = 8
RATE_LIMIT_JITTER_MAX = 15
# Transient errors (network status 0, HTTP 502/503/504) are retried inside the
# loop instead of exiting at once; after this many in a row we exit 1 so the
# workflow's cooldown + re-chain logic takes over.
TRANSIENT_HTTP_STATUSES = (502, 503, 504)
MAX_CONSECUTIVE_TRANSIENT_ERRORS = 5
TRANSIENT_RETRY_SLEEP = 10
KST = timezone(timedelta(hours=9))

_PRIVATE_KEY = None

# Never let these identifiers reach the logs of this public repository.
_SENSITIVE_VALUES = [
    v for v in (OCI_TENANCY, OCI_USER, OCI_FINGERPRINT, OCI_AD, OCI_SUBNET_ID, OCI_IMAGE_ID) if v
]
_OCID_PATTERN = re.compile(r"ocid1\.[A-Za-z0-9._-]+")


def redact(text):
    text = str(text)
    for value in _SENSITIVE_VALUES:
        text = text.replace(value, "[redacted]")
    return _OCID_PATTERN.sub("[redacted-ocid]", text)


def log(message):
    now_utc = datetime.now(timezone.utc)
    now_kst = now_utc.astimezone(KST)
    print(
        f"[{now_utc.strftime('%Y-%m-%d %H:%M:%S')} UTC / "
        f"{now_kst.strftime('%Y-%m-%d %H:%M:%S')} KST] {redact(message)}",
        flush=True,
    )


def get_private_key():
    global _PRIVATE_KEY
    if _PRIVATE_KEY is None:
        _PRIVATE_KEY = serialization.load_pem_private_key(
            OCI_KEY_PEM.encode("utf-8"), password=None
        )
    return _PRIVATE_KEY


class OciRequestError(Exception):
    def __init__(self, method, path, status, data):
        self.method = method
        self.path = path
        self.status = status
        self.data = data
        super().__init__(
            f"{method} {path} failed: HTTP {status} {render_error(data)}"
        )


def is_transient_status(status):
    """Network error (status 0) or a gateway 5xx — worth retrying in the loop."""
    return status == 0 or status in TRANSIENT_HTTP_STATUSES


def oci_request(method, url, body=None, timeout=25, extra_headers=None):
    """Sign and send an OCI REST request (HTTP Signature, RSA-SHA256)."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    target = parsed.path + ("?" + parsed.query if parsed.query else "")
    date_str = email.utils.formatdate(usegmt=True)

    body_bytes = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"date": date_str, "host": host}
    signed_headers = ["(request-target)", "date", "host"]

    if method.upper() in ("POST", "PUT", "PATCH"):
        payload = body_bytes or b""
        content_sha256 = base64.b64encode(hashlib.sha256(payload).digest()).decode(
            "ascii"
        )
        headers["x-content-sha256"] = content_sha256
        headers["content-length"] = str(len(payload))
        headers["content-type"] = "application/json"
        signed_headers.extend(["content-length", "content-type", "x-content-sha256"])

    signing_lines = []
    for header in signed_headers:
        if header == "(request-target)":
            signing_lines.append(f"(request-target): {method.lower()} {target}")
        else:
            signing_lines.append(f"{header}: {headers[header]}")
    signing_string = "\n".join(signing_lines).encode("utf-8")

    signature = get_private_key().sign(
        signing_string, padding.PKCS1v15(), hashes.SHA256()
    )
    signature_b64 = base64.b64encode(signature).decode("ascii")
    key_id = f"{OCI_TENANCY}/{OCI_USER}/{OCI_FINGERPRINT}"
    headers["authorization"] = (
        f'Signature version="1",headers="{" ".join(signed_headers)}",'
        f'keyId="{key_id}",algorithm="rsa-sha256",signature="{signature_b64}"'
    )
    # Extra headers (e.g. opc-retry-token) are sent unsigned: they are not in
    # signed_headers, so the RSA-SHA256 signature stays exactly as before.
    if extra_headers:
        headers.update(extra_headers)

    conn = http.client.HTTPSConnection(host, timeout=timeout)
    try:
        conn.request(method.upper(), target, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        status = resp.status
    finally:
        conn.close()

    try:
        data = json.loads(raw) if raw else {}
    except Exception:
        data = {"raw": raw}
    return status, data


def api_request(method, url, body=None, retry_401=3, extra_headers=None):
    """OCI request with 401 retry (new API keys sometimes take a moment)."""
    status, data = 0, {}
    for attempt in range(retry_401 + 1):
        try:
            status, data = oci_request(method, url, body, extra_headers=extra_headers)
        except Exception as exc:  # network/transient
            status, data = 0, {"message": f"{type(exc).__name__}: {exc}"}
            log(f"network error during {method} {url}: {type(exc).__name__}: {exc}")
            if attempt < retry_401:
                time.sleep(2)
                continue
            return status, data
        if status != 401:
            return status, data
        if attempt < retry_401:
            time.sleep(1)
    return status, data


def list_active_a1_instances():
    url = f"{OCI_BASE}/instances?compartmentId={urllib.parse.quote(OCI_TENANCY)}"
    status, data = api_request("GET", url)
    if status != 200 or not isinstance(data, list):
        raise OciRequestError("GET", "/instances", status, data)
    return [
        inst
        for inst in data
        if inst.get("shape") == SHAPE
        and inst.get("lifecycleState") not in ("TERMINATED", "TERMINATING")
    ]


def build_launch_payload(display_name):
    return {
        "availabilityDomain": OCI_AD,
        "compartmentId": OCI_TENANCY,
        "displayName": display_name,
        "shape": SHAPE,
        "shapeConfig": {"ocpus": OCPUS, "memoryInGBs": MEMORY_IN_GBS},
        "sourceDetails": {
            "sourceType": "image",
            "imageId": OCI_IMAGE_ID,
            "bootVolumeSizeInGBs": BOOT_VOLUME_SIZE_IN_GBS,
        },
        "createVnicDetails": {
            "subnetId": OCI_SUBNET_ID,
            "assignPublicIp": True,
        },
        "metadata": {"ssh_authorized_keys": OCI_SSH_PUB},
    }


def render_error(data):
    if isinstance(data, dict):
        code = data.get("code", "")
        message = data.get("message", "")
        if code or message:
            return redact(f"{code}: {message}".strip(": "))
    return redact(json.dumps(data, ensure_ascii=False)[:2000])


def sleep_within_budget(started_at, seconds):
    remaining = MAX_SECONDS - (time.monotonic() - started_at)
    if remaining <= 0:
        return False
    time.sleep(min(seconds, remaining))
    return True


def main():
    started_at = time.monotonic()
    attempt = 0
    log(
        f"Starting OCI A1 sniper: region={OCI_REGION} shape={SHAPE} "
        f"{OCPUS:g} OCPU/{MEMORY_IN_GBS:g}GB boot={BOOT_VOLUME_SIZE_IN_GBS}GB target={TARGET_COUNT} "
        f"max_seconds={MAX_SECONDS}"
    )

    while True:
        attempt += 1
        transient_streak = 0

        # GET /instances: a transient failure (network error / 502 / 503 / 504)
        # is retried in place; an auth/permission/request error is still fatal.
        while True:
            try:
                active = list_active_a1_instances()
                break
            except OciRequestError as exc:
                if not is_transient_status(exc.status):
                    log(f"#{attempt} FATAL list error: {exc}")
                    sys.exit(1)
                transient_streak += 1
                log(
                    f"#{attempt} GET /instances transient error (HTTP {exc.status}, "
                    f"consecutive={transient_streak}/{MAX_CONSECUTIVE_TRANSIENT_ERRORS}): "
                    f"{render_error(exc.data)} — retrying in {TRANSIENT_RETRY_SLEEP}s"
                )
            except Exception as exc:
                log(f"#{attempt} FATAL list error: {type(exc).__name__}: {exc}")
                sys.exit(1)
            if transient_streak >= MAX_CONSECUTIVE_TRANSIENT_ERRORS:
                log(
                    f"#{attempt} FATAL {transient_streak} consecutive transient errors "
                    f"on GET /instances; exiting 1"
                )
                sys.exit(1)
            if not sleep_within_budget(started_at, TRANSIENT_RETRY_SLEEP):
                log("Time budget reached; exiting 0")
                sys.exit(0)
        # A definitive GET response ends any transient-error streak.
        transient_streak = 0

        count = len(active)
        if count >= TARGET_COUNT:
            log(f"ALL_READY count={count}")
            sys.exit(42)

        next_idx = count + 1
        display_name = f"{NAME_PREFIX}-{next_idx}"
        payload = build_launch_payload(display_name)

        # One opc-retry-token per logical creation attempt. When the outcome of
        # a request is ambiguous (network error / 502 / 503 / 504) the retry
        # reuses the same token so OCI cannot create a second instance; a
        # definitive answer (capacity, 429, 200/201) moves to a fresh UUID.
        retry_token = str(uuid.uuid4())
        log(
            f"#{attempt} POST /instances name={display_name} "
            f"opc-retry-token={retry_token[:8]}…"
        )
        while True:
            try:
                status, data = api_request(
                    "POST",
                    f"{OCI_BASE}/instances",
                    payload,
                    extra_headers={"opc-retry-token": retry_token},
                )
            except Exception as exc:
                log(f"#{attempt} FATAL launch exception: {type(exc).__name__}: {exc}")
                sys.exit(1)

            if not is_transient_status(status):
                break

            transient_streak += 1
            log(
                f"#{attempt} POST /instances transient error (HTTP {status}, "
                f"opc-retry-token={retry_token[:8]}…, "
                f"consecutive={transient_streak}/{MAX_CONSECUTIVE_TRANSIENT_ERRORS}): "
                f"{render_error(data)} — retrying with the same token in "
                f"{TRANSIENT_RETRY_SLEEP}s"
            )
            if transient_streak >= MAX_CONSECUTIVE_TRANSIENT_ERRORS:
                log(
                    f"#{attempt} FATAL {transient_streak} consecutive transient errors "
                    f"on POST /instances; exiting 1"
                )
                sys.exit(1)
            if not sleep_within_budget(started_at, TRANSIENT_RETRY_SLEEP):
                log("Time budget reached; exiting 0")
                sys.exit(0)

        code = str(data.get("code", "")) if isinstance(data, dict) else ""
        message = str(data.get("message", "")) if isinstance(data, dict) else ""

        if status in (200, 201) and isinstance(data, dict) and data.get("id"):
            total_a1 = count + 1
            log(
                f"#{attempt} CREATED name={data.get('displayName')} "
                f"state={data.get('lifecycleState')} total_a1={total_a1}"
            )
            if total_a1 >= TARGET_COUNT:
                log(f"ALL_READY count={total_a1}")
                sys.exit(42)
            # Below target (only when TARGET_COUNT > 1); keep looping for the next one.
            if not sleep_within_budget(started_at, 5):
                log("Time budget reached; exiting 0")
                sys.exit(0)
            continue

        if status == 500 and (
            "Out of host capacity" in message or "Out of capacity" in message
        ):
            sleep_seconds = ATTEMPT_INTERVAL + random.uniform(0, CAPACITY_JITTER_MAX)
            log(
                f"#{attempt} Out of capacity (name={display_name}); sleeping "
                f"{sleep_seconds:.1f}s "
                f"(interval {ATTEMPT_INTERVAL}s + jitter 0-{CAPACITY_JITTER_MAX}s)"
            )
        elif status == 429 or code == "TooManyRequests":
            sleep_seconds = RATE_LIMIT_SLEEP + random.uniform(0, RATE_LIMIT_JITTER_MAX)
            log(
                f"#{attempt} Rate limited (HTTP {status} {code}): {message}; sleeping "
                f"{sleep_seconds:.1f}s "
                f"(cooldown {RATE_LIMIT_SLEEP}s + jitter 0-{RATE_LIMIT_JITTER_MAX}s)"
            )
        else:
            log(
                f"#{attempt} FATAL HTTP {status} {render_error(data)} "
                f"name={display_name}"
            )
            sys.exit(1)

        if not sleep_within_budget(started_at, sleep_seconds):
            log("Time budget reached; exiting 0")
            sys.exit(0)


if __name__ == "__main__":
    main()
