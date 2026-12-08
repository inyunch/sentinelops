# STATUS — SentinelOps
<!-- At most 50 lines. Overwrite Now/Next/Blockers each session; append to Log (keep last 10 lines). -->
Last updated: 2026-12-07 (branch detect-playbook-tamper: issue #4, claim audit, runbook TestEventPattern step)

## Phase
- [x] 01-prfaq (direction approved by the owner; decision table is the source of truth)
- [~] 02-requirements  [~] 03-cost-model  [~] 04-architecture+ADR (WA review TBD)  [~] 05-threat-model
- [~] build (POC on moto, no cloud account)  [~] 06-results (POC)  [x] 07-retro (POC scope)

## Now
- Issue #4 done offline: 18 rules (Lambda tamper calls extended; new eventbridge-detection-rule-tampered, kms-key-disabled-or-policy-changed); matcher supports `$or`; real Splunk KMS samples in the replay.
- Claim audit: README, resume-bullets, PR/FAQ now separate built from designed ("Next steps (Phase 2, not built yet)").
- Found deploy blocker #5: no CloudTrail trail in Terraform, so EventBridge would get no CloudTrail API events.

## Next (ordered, smallest first)
1. #5: add a single-Region trail (CMK bucket, read + write management events) with a test, before any deploy.
2. `terraform plan` for infra/envs/sandbox (the owner: sandbox credentials + state bucket).
3. Deploy day (runbook-deploy.md): step 2b runs the 88 TestEventPattern checks; 3d checks the tamper alerts.
4. Well-Architected review once Terraform exists.

## Blockers / decisions needed from the owner
- #5 trail design (adds a bucket, bucket policy and key policy): approve before it is built.
- Tamper rules alert on the owner's own SSO apply/destroy (not terraform-ci). Keep as is (no click-ops principle), or deploy via terraform-ci only?
- PR/FAQ: kept as the target-state press release with a "Built vs. designed" banner + Next steps, rather than rewritten in future tense. OK?
- Still open: attack set D10 (10 items, target 9); ebs-snapshot-shared-externally alert-only; iam-backdoor-role-trust service-role noise (#3).
- gitleaks: CI pins 8.21.2, local has 8.30.1 (diverged on PR #6). Pin one version for both? Needs a `.github/workflows/` change (docs/harness-log.md).
- Stale local branch `ci-workflow` is not merged into main (its CI commit was redone on poc); delete it?

## Verified facts (with evidence)
- `make verify-fast`: 197 passed, 88 skipped, checkov 111/0/16, exit 0 (docs/evidence/verify-fast-2026-12-07.txt)
- `make fp-budget`: 1,939,207 flaws.cloud events, 171 matches with 18 rules; new rules 0 (docs/evidence/flaws-fp-budget.json)
- Replay: 19 of 19 labeled checks on 18 real Splunk records, 10 rules (tests/replay/splunk/manifest.yml)
- Codex review 2026-12-07: no actionable defects (docs/evidence/codex-review-2026-12-07.txt)
- Terraform: fmt, tflint, checkov pass. Not planned, not deployed.

## Log (newest last, max 10)
- 2026-12-05 | poc | aligned with decision table; Codex P1s fixed | 5323b5f, c81cdb1
- 2026-12-05 | poc | Terraform: budget alert + detection rules (fmt/validate only, no plan: no credentials) | c01a498
- 2026-12-05 | poc | merged main; Splunk replay (read-only rule state fix); flaws.cloud FP budget | b01ee52 +
- 2026-12-05 | poc | issues #2/#3, playbook Lambda Terraform, Codex P1s (role bound to function, alert key) | ffbdd0b, 559fb1e +
- 2026-12-06 | poc | README, 07-retro, runbook-deploy, resume-bullets; demo bucket + force_destroy toggles | 204f530
- 2026-12-06 | poc | CI pushed and green; PR #1 merged into main | 559dbc6
- 2026-12-07 | detect-playbook-tamper | issue #4 rules, $or matcher, claim audit, runbook 2b/3d, issue #5 | PR #6
