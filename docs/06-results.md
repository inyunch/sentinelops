# SentinelOps — Results (POC)

Evidence: `docs/evidence/poc-verify-fast.txt` (command `make verify-fast`, moto backend, 2026-12-05).

| Requirement | Result | Evidence |
|---|---|---|
| AC1–AC2 rules + fixtures | 5 rules, 14 fixtures (6 positive, 8 negative), all pass the offline matcher | test_detections.py |
| AC3 TestEventPattern agreement | 14 tests **skipped**: moto does not implement it. Run against the AWS Emulator or a sandbox | run-with-aws-emulator.md |
| AC4–AC8 S3 playbook | dry-run default, remediation, allowlist skip, before-state evidence, idempotency, CMK evidence: pass | test_s3_playbook.py |
| AC9 unsupported operator raises | pass | test_detections.py |
| Totals | 24 passed, 14 skipped, ruff clean | poc-verify-fast.txt |

Found during the POC: the matcher did not match an object pattern against an array of objects (EBS snapshot share). Fixed in code; the positive fixture caught it.

## Not measured (needs a sandbox account, phase 2)
Detection coverage of Stratus techniques, MTTD, MTTR, cost, and IAM/SCP enforcement: TBD (not measured).
