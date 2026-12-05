# SentinelOps — Results (POC)

Evidence: `docs/evidence/verify-fast-2026-12-05.txt` (command `make setup && . .venv/Scripts/activate && make verify-fast`, moto backend, Windows Git Bash, Python 3.12.10, 2026-12-05). Earlier POC run: `docs/evidence/poc-verify-fast.txt`.

| Requirement | Result | Evidence |
|---|---|---|
| AC1–AC2 rules + fixtures | 10 rules, 39 fixtures (23 positive, 16 negative), all pass the offline matcher; every rule has a NIST CSF 2.0 Detect/Respond ID | test_detections.py |
| AC3 TestEventPattern agreement | 39 tests **skipped**: moto does not implement it, and the AWS Emulator is not installed on this machine. Run against the emulator or a sandbox | run-with-aws-emulator.md |
| AC4–AC8, AC6b S3 playbook | dry-run default, remediation, allowlist needs tag AND Terraform list, before-state evidence, idempotency, CMK evidence, resume after a failed remediation, events without an id rejected: pass | test_s3_playbook.py |
| AC9 unsupported operator raises | pass | test_detections.py |
| AC10 attack set (D10) | 10 items defined; 9 map to rules that list them, 1 documented gap; all three playbooks exercised: pass | test_coverage.py |
| AC11 SCP-denied StopLogging matches | pass | cloudtrail-logging-stopped/fixtures/positive_3.json |
| Totals | 62 passed, 39 skipped, ruff clean, gitleaks: no leaks | verify-fast-2026-12-05.txt |

Found during the POC: the matcher did not match an object pattern against an array of objects (EBS snapshot share). Fixed in code; the positive fixture caught it.

Found in review (2026-12-05, Codex): look-alike CI roles evaded two rules, a failed remediation was later reported as handled, and five rules missed equivalent API calls. Each fix has a fixture or test that failed first (see the PR #1 comment).

## Not measured (needs a sandbox account, phase 2)
Detection coverage of the attack set, MTTD, MTTR, cost, and IAM/SCP enforcement: TBD (not measured).
