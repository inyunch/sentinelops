# STATUS — SentinelOps
<!-- At most 50 lines. Overwrite Now/Next/Blockers each session; append to Log (keep last 10 lines). -->
Last updated: 2026-12-06 (branch poc, resume-ready docs; CI blocked on token scope)

## Phase
- [x] 01-prfaq (direction approved by the owner; decision table is the source of truth)
- [~] 02-requirements  [~] 03-cost-model  [~] 04-architecture+ADR (WA review TBD)  [~] 05-threat-model
- [~] build (POC on moto, no cloud account)  [~] 06-results (POC)  [ ] 07-retro

## Now
- README (order, demo, results with evidence), 07-retro, runbook-deploy, resume-bullets written. CI workflow ready on local branch `ci-workflow`; push needs a GitHub token with the `workflow` scope.

## Next (ordered, smallest first)
0. `gh auth refresh -h github.com -s workflow`, push `ci-workflow`, get CI green, merge PR #1 (the owner's resume-ready list, step 6).
1. `terraform plan` for infra/envs/sandbox: needs sandbox credentials and a state bucket (`terraform init -backend-config="bucket=..."`). Not run yet.
2. Phase 2 trail must log read events, or ec2-password-data-requested never fires (readonly_events rule state is set).
3. Install the AWS Emulator and run the 68 TestEventPattern checks (docs/run-with-aws-emulator.md).
4. Well-Architected review once Terraform exists.

## Blockers / decisions needed from the owner
- Confirm the corrected attack set: 10 items, target 9 (01-prfaq.md, D10).
- Confirm rule response changes: ebs-snapshot-shared-externally is alert-only (no snapshot playbook in scope).
- Confirm: iam-backdoor-role-trust keeps alerting on manual service-role creation (labeled expected noise, not tuned; issue #3).

## Verified facts (with evidence)
- `make verify-fast`: 160 passed, 68 skipped, exit 0 (docs/evidence/verify-fast-2026-12-06.txt)
- `make fp-budget`: 1,939,207 flaws.cloud events, 171 matches with 16 rules (docs/evidence/flaws-fp-budget.json)
- Terraform (alerts topic + CMK, $30 budget, 16 EventBridge rules, S3 playbook Lambda + role + evidence bucket, optional demo bucket): fmt, validate, tflint, checkov pass (111 passed, 0 failed, 16 skipped per ADR-0007/0008). Not planned, not deployed.

## Log (newest last, max 10)
- 2026-12-04 | prfaq-local | PR/FAQ draft + decision table | 558625b
- 2026-12-05 | poc | POC: docs 01-05, code, tests, results | PR #1 opened
- 2026-12-05 | poc | merged prfaq-local; PR/FAQ kept, STATUS rewritten | e85f825
- 2026-12-05 | poc | aligned with decision table; Codex P1s fixed | 5323b5f, c81cdb1
- 2026-12-05 | poc | Terraform: budget alert + detection rules (fmt/validate only, no plan: no credentials) | c01a498
- 2026-12-05 | poc | merged main; Splunk replay (read-only rule state fix); flaws.cloud FP budget | b01ee52 +
- 2026-12-05 | poc | issues #2/#3, playbook Lambda Terraform, Codex P1s (role bound to function, alert key) | ffbdd0b, 559fb1e +
- 2026-12-06 | poc | README, 07-retro, runbook-deploy, resume-bullets; demo bucket + force_destroy toggles | (this commit)
