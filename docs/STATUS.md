# STATUS — SentinelOps
<!-- At most 50 lines. Overwrite Now/Next/Blockers each session; append to Log (keep last 10 lines). -->
Last updated: 2026-12-05 (branch poc, aligned with the PR/FAQ, Codex review fixed)

## Phase
- [x] 01-prfaq (direction approved by the owner; decision table is the source of truth)
- [~] 02-requirements  [~] 03-cost-model  [~] 04-architecture+ADR (WA review TBD)  [~] 05-threat-model
- [~] build (POC on moto, no cloud account)  [~] 06-results (POC)  [ ] 07-retro

## Now
- poc aligned with the PR/FAQ decision table; Codex P1s fixed with TDD; P2s in issues #2 and #3.

## Next (ordered, smallest first)
1. `terraform plan` for infra/envs/sandbox: needs sandbox credentials and a state bucket (`terraform init -backend-config="bucket=..."`). Not run yet.
2. Install the AWS Emulator and run the 39 TestEventPattern checks (docs/run-with-aws-emulator.md).
3. Well-Architected review once Terraform exists.

## Blockers / decisions needed from the owner
- Confirm the corrected attack set: 10 items, target 9 (01-prfaq.md, D10).
- Confirm rule response changes: ebs-snapshot-shared-externally is alert-only (no snapshot playbook in scope).

## Verified facts (with evidence)
- `make verify-fast`: 62 passed, 39 skipped, exit 0 (docs/evidence/verify-fast-2026-12-05.txt)
- Terraform (alerts topic + CMK, $30 budget, 10 EventBridge rules): fmt, validate, tflint, checkov pass (25 passed, 3 skipped per ADR-0007). Not planned, not deployed.

## Log (newest last, max 10)
- 2026-12-04 | main | repo created with starter files | initial commit
- 2026-12-04 | prfaq-local | PR/FAQ draft + decision table | 558625b
- 2026-12-05 | poc | POC: docs 01-05, code, tests, results | PR #1 opened
- 2026-12-05 | poc | merged prfaq-local; PR/FAQ kept, STATUS rewritten | e85f825
- 2026-12-05 | poc | aligned with decision table; Codex P1s fixed | 5323b5f, c81cdb1
- 2026-12-05 | poc | Terraform: budget alert + detection rules (fmt/validate only, no plan: no credentials) | local commit
