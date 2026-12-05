# STATUS — SentinelOps
<!-- At most 50 lines. Overwrite Now/Next/Blockers each session; append to Log (keep last 10 lines). -->
Last updated: 2026-12-05 by POC session (branch poc)

## Phase
- [x] 01-prfaq (draft)  [x] 02-requirements (draft, [default] items to confirm)  [x] 03-cost-model (estimates)  [~] 04-architecture+ADR (WA review TBD)
- [x] 05-threat-model  [~] build (POC only)  [x] 06-results (POC)  [ ] 07-retro

## Now
- POC on branch `poc` (PR open): docs 01-05 + ADRs, code, tests, docs/06-results.md. No cloud account used.

## Next (ordered, smallest first)
1. The owner: review the PR; confirm or change every **[default]** in docs/02-requirements.md.
2. Run the tests locally (`make setup`), then with the AWS Emulator if AWS (docs/run-with-aws-emulator.md).
3. Phase 2: Terraform for the sandbox + budget alert, then the WA review.

## Blockers / decisions needed from the owner
- The **[default]** decisions in docs/02-requirements.md.

## Verified facts (with evidence)
- `make verify-fast`: passes on branch poc (docs/evidence/poc-verify-fast.txt)
- Sandbox infra: not deployed; budget alert: missing

## Log (newest last, max 10)
- 2026-12-04 | main | repo created with starter files | initial commit
- 2026-12-05 | poc | POC: docs 01-05, code, tests, results | PR opened
