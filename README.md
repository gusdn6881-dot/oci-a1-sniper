# Oracle A1 Sniper

Public GitHub Actions workflow that retries creating Oracle Cloud Always Free
`VM.Standard.A1.Flex` instance (2 OCPU / 12 GB RAM, **100 GB boot volume** —
`BOOT_VOLUME_SIZE_IN_GBS = 100` in `sourceDetails.bootVolumeSizeInGBs`, added
2026-12-26; target **1 instance** —
`TARGET_COUNT = 1`; changed from 2 on 2026-12-25) in `ap-osaka-1` whenever
host capacity opens up.

- Workflow: `.github/workflows/sniper.yml`
- Script: `sniper.py` (OCI REST API, HTTP Signature RSA-SHA256)
- Continuous loop: each run tries once every ~90 seconds (measured ~92s between
  requests) for up to 340 minutes (`timeout-minutes: 350`, inside GitHub's
  6-hour job limit). 60s spacing tripped OCI tenant HTTP 429 on about half of
  attempts, so 120s was tried first (~122s per check); a 90s test on 2026-12-25
  ran 7 consecutive capacity checks with 0 HTTP 429. A 75s test on 2026-12-25
  evening hit HTTP 429 (`TooManyRequests`) on every other attempt (3 of 5 after
  the first), cutting effective capacity checks to ~258s apart, so the interval
  stays at 90s. A concurrency group
  (`oci-a1-sniper`, `cancel-in-progress: false`) keeps one run active at a time.
- Self-chaining: unless the target is reached (exit code 42 → `ALL_READY`), the
  last step dispatches the next run with `workflow_dispatch` using the job's
  `GITHUB_TOKEN` (`permissions: actions: write`), so it starts the moment the
  current run ends. When all instances are ready the workflow disables itself
  and does not chain again.
- Safety net: a `*/30 * * * *` schedule re-queues the workflow if a chain ever
  breaks (the concurrency group serializes it behind the running job).
- Logs never contain secrets, OCIDs, or IPs: credentials come only from GitHub
  Actions Secrets (masked by the runner) and `sniper.py` redacts any
  `ocid1.*` identifier before printing.
