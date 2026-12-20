# Oracle A1 Sniper

Public GitHub Actions workflow that retries creating Oracle Cloud Always Free
`VM.Standard.A1.Flex` instances (2 OCPU / 12 GB RAM each, target 2 instances)
in `ap-osaka-1` whenever host capacity opens up.

- Workflow: `.github/workflows/sniper.yml`
- Script: `sniper.py` (OCI REST API, HTTP Signature RSA-SHA256)
- Schedule: every 15 minutes, with a 19-minute retry loop inside each run
  (one attempt every ~60 seconds), serialized by a concurrency group.
- When 2 `VM.Standard.A1.Flex` instances exist or are created, the workflow
  disables itself automatically.

All OCI credentials and identifiers live in **GitHub Actions Secrets**; no
secrets, OCIDs, or keys are committed to this repository.
