# STATUS — SentinelOps
<!-- At most 50 lines. Overwrite Now/Next/Blockers each session; append to Log (keep last 10 lines). -->
Last updated: 2026-12-05 (branch poc, after merging prfaq-local)

## Phase
- [x] 01-prfaq (direction approved by the owner; decision table is the source of truth)
- [~] 02-requirements  [~] 03-cost-model  [~] 04-architecture+ADR (WA review TBD)  [~] 05-threat-model
- [~] build (POC on moto, no cloud account)  [~] 06-results (POC)  [ ] 07-retro

## Now
- POC from branch `poc` (PR #1) merged with the approved PR/FAQ. Aligning docs 02-05, ADRs, src/ and tests/ with the PR/FAQ decision table.

## Next (ordered, smallest first)
1. Finish the alignment, run `make verify-fast`, review, push poc, comment on PR #1.
2. Phase 2: Terraform for the budget alert and detection rules (fmt/validate/plan only).
3. Well-Architected review once Terraform exists.

## Blockers / decisions needed from the owner
- None open from the decision table; any new ones are listed in the PR #1 comment.

## Verified facts (with evidence)
- `make verify-fast` on poc before the merge: 24 passed, 14 skipped (docs/evidence/poc-verify-fast.txt)
- Sandbox infra: not deployed; budget alert: missing

## Log (newest last, max 10)
- 2026-12-04 | main | repo created with starter files | initial commit
- 2026-12-04 | prfaq-local | PR/FAQ draft + decision table | 558625b
- 2026-12-05 | poc | POC: docs 01-05, code, tests, results | PR #1 opened
- 2026-12-05 | poc | merged prfaq-local; PR/FAQ kept, STATUS rewritten | merge commit
