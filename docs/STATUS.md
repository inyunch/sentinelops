# STATUS — SentinelOps
<!-- At most 50 lines. Overwrite Now/Next/Blockers each session; append to Log (keep last 10 lines). -->
Last updated: 2026-12-14 (branch fix/playbook-headobject-403, PR #12: first sandbox deploy)

## Phase
- [x] 01-prfaq (direction approved by the owner; decision table is the source of truth)
- [~] 02-requirements  [~] 03-cost-model  [x] 04-architecture+ADR (WA review: docs/wa-review.md, issues #13 #14)  [~] 05-threat-model
- [~] build (deployed once to the sandbox, destroyed the same day)  [~] 06-results (sandbox steps 1-3 measured)  [x] 07-retro (POC scope)

## Now
- **Stack destroyed** 2026-12-11 ~20:37Z (docs/evidence/teardown-2026-12-11.txt): only the state bucket and 3 PendingDeletion keys (deleted 2026-12-18) remain.
- Runbook steps 1-3 done: 2b 88/88 TestEventPattern; 3a dry run (after the 403 fix); 3b/3c 5 of 5 remediated, detect median 6.8 s / max 9.5 s, remediate median 7 s / max 12 s; alert email median 24 s / max 37 s; step 4 Stratus 5 of 5 detected (6 of 6 D10 items run; ec2-get-password-data was measurable but not run); 3d tamper rules matched.
- Real cost (Cost Explorer 2026-12-14, estimated): $0.075 gross, $0.00 net after credits (docs/evidence/cost-explorer-2026-12-14.txt).
- Deploy found a real bug: playbook role lacked s3:ListBucket (HeadObject 403). Fixed test first in PR #12 (applied to the sandbox from the branch).

## Next (ordered)
1. Merge PR #12 once CI is green.
2. Decide #14, then fix #13 (playbook failure alarms).
3. After 2027-01-01: re-check the closed December bill in Cost Explorer.

## Blockers / decisions needed from the owner
- GitHub Actions did not start on PR #12: account billing / spending limit (GitHub Settings -> Billing & plans).
- The DLQ holds 1 message from the failed 03:48Z dry run (evidence of the 403); it is deleted with the stack.
- WA review high-risk: #13 silent playbook failures (alarms), #14 single-Region blind spot (needs a decision: SCP, multi-Region trail or GuardDuty).
- Still open from earlier: gitleaks version pin in CI (`.github/workflows/`), stale branch `ci-workflow`, attack set D10.

## Verified facts (with evidence)
- `make verify` (verify-fast + conftest: 11 unit tests, 7 rules on a 73-resource plan): exit 0 (docs/evidence/verify-2026-12-11.txt)
- Sandbox apply: 73 added; trail logging; 18 rules enabled; SNS subscription confirmed by the owner
- docs/evidence/test-event-pattern-2026-12-10.txt, playbook-dry-run-2026-12-10.txt, playbook-remediation-2026-12-10.txt, tamper-alerts-2026-12-10.txt
- `make fp-budget`: 1,939,207 flaws.cloud events, 171 matches with 18 rules (docs/evidence/flaws-fp-budget.json)

## Log (newest last, max 10)
- 2026-12-05 | poc | aligned with decision table; Codex P1s fixed | 5323b5f, c81cdb1
- 2026-12-05 | poc | Terraform: budget alert + detection rules (fmt/validate only, no plan: no credentials) | c01a498
- 2026-12-05 | poc | merged main; Splunk replay (read-only rule state fix); flaws.cloud FP budget | b01ee52 +
- 2026-12-05 | poc | issues #2/#3, playbook Lambda Terraform, Codex P1s (role bound to function, alert key) | ffbdd0b, 559fb1e +
- 2026-12-06 | poc | README, 07-retro, runbook-deploy, resume-bullets; demo bucket + force_destroy toggles | 204f530
- 2026-12-06 | poc | CI pushed and green; PR #1 merged into main | 559dbc6
- 2026-12-07 | detect-playbook-tamper | issue #4 rules, $or matcher, claim audit, runbook 2b/3d, issue #5 | PR #6
- 2026-12-11 | fix/playbook-headobject-403 | first sandbox deploy (73 added); 2b 88/88; playbook 403 fixed; 3a-3d measured | PR #12
