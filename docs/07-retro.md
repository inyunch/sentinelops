# SentinelOps — Retrospective (POC, 2026-12-04 to 2026-12-06)

Scope: the offline proof of concept on branch `poc` (PR #1): 16 detection rules, the S3 Block Public Access playbook, replay against real CloudTrail, and Terraform for the budget, rules and playbook. Nothing was deployed. Numbers come from [`06-results.md`](06-results.md) and the files in [`evidence/`](evidence).

## What worked
- **Decisions first.** The PR/FAQ decision table ([`01-prfaq.md`](01-prfaq.md), D1–D10) settled scope before code. When the merged POC disagreed with it, a single list of differences turned into tests.
- **Rules as data, tested both ways.** Every rule has positive *and* negative fixtures. Negatives caught over-broad patterns each time a rule was written broad first.
- **Real data, offline.** Two public datasets tested the rules with no AWS spend:
  - Splunk attack_data: 13 recorded attack events, 14 labeled checks, all pass.
  - flaws.cloud: 1,939,207 real events, 171 alerts, 0 false positives after one fix.
  Both found problems that synthetic fixtures had not ([below](#what-the-tests-and-codex-caught)).
- **Two kinds of review.** A standard `codex review` plus an adversarial pass with a narrow scope (playbooks, detections, then IAM/Terraform). The adversarial passes found most of the P1s.
- **Low-memory tooling.** `make fp-budget` streams one CloudTrail record at a time from a 240 MB archive, so it ran next to another heavy job.

## What did not work
- **My own decision 10 was wrong at first.** `s3-backdoor-bucket-policy` shares a bucket with one external account, which Block Public Access does not treat as public, so it could not exercise the playbook. Corrected to a 10-item set, target 9; the owner still has to confirm.
- **Round 1 Terraform would not have alerted on everything.** Every rule was `ENABLED`, so the read-only `GetPasswordData` rule could never fire, and the alert key's condition would have blocked EventBridge from publishing at all. Both were found before any deploy, by the replay and Codex, not by `terraform validate`.
- **Windows friction.** `make setup` failed on the `python3` App Installer stub, and a stop hook ran without the venv. Both fixed in the Makefile.
- **Not verifiable here.** No AWS Emulator (68 `TestEventPattern` checks skipped), no sandbox credentials (`terraform plan` never ran), and the GitHub token lacked the `workflow` scope, so CI could not be pushed at first.

## What the tests and Codex caught
| Caught by | Problem | Fix |
|---|---|---|
| Positive fixture (POC) | The matcher did not match an object pattern against an array of objects (snapshot share) | Matcher fixed |
| Codex review, round 1 (P1 ×2) | `terraform-ci` exclusion without a trailing `/` also exempted `terraform-ci-backdoor`; the same mistake was in two rules | Fixed; guard test `test_no_rule_excludes_principals_by_a_loose_arn_prefix` ([harness log](harness-log.md)) |
| Codex review, round 1 (raised to P1) | A failed remediation was later reported as `already-handled` | Done-marker tag written only after the action succeeds; retry test |
| Codex adversarial, round 1 (P1) | Events without an id shared one evidence key and suppressed each other; 5 rules missed equivalent API calls (e.g. public snapshot share) | Reject events without id; new fixtures and rules |
| Splunk replay | `GetPasswordData` is read-only: EventBridge delivers it only to a rule in state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` | `readonly_events` in rule.yml sets that state in Terraform |
| flaws.cloud budget | `ebs-snapshot-shared-externally` fired on a share with the account itself | Pattern excludes the own account; negative fixture |
| Codex adversarial, round 3 (P1) | The playbook role's grants worked from any Lambda given the role, skipping the handler's checks | Grants require `lambda:SourceFunctionArn` |
| Codex adversarial, round 3 (P1) | `aws:SourceAccount` on the alert key's EventBridge grant is unsupported for EventBridge to encrypted SNS: every alert would fail | Unconditioned EventBridge statement; ADR-0007 amended |
| Self-review | Other ways to switch the playbook off (concurrency 0, rule disable, key deletion) | Issue [#4](https://github.com/inyunch/sentinelops/issues/4) |

Disagreed with Codex, with reasons in PR #1:
- The quarantine-policy prefix only matches AWS-managed policies; a negative fixture proves it.
- Denied API calls should still alert, because the attempt is the signal.

## Key decisions
| Decision | Why | Record |
|---|---|---|
| Sigma-style metadata plus the native EventBridge pattern (no converter) | CI tests the exact pattern that gets deployed | [ADR-0001](adr/0001-detection-rule-format.md) |
| moto in CI, AWS Emulator locally | Free and offline; neither proves IAM denials | [ADR-0002](adr/0002-poc-test-backends.md) |
| 4 accounts, plain Terraform, no Control Tower | Shows IAM/SCP skills and keeps Config scope under control | [ADR-0003](adr/0003-accounts-and-terraform.md) |
| One Region, `us-east-1` | Cost, and fewer places to miss an alert | [ADR-0004](adr/0004-single-region.md) |
| Security Hub CSPM (FSBP only), GuardDuty foundational + S3, Config on selected types | Fits the $30/month cap | [ADR-0005](adr/0005-detection-services-scope.md) |
| Auto-fix only S3 Block Public Access; contain-then-approve for keys and instances | Enabling Block Public Access cannot cause an outage; deleting keys or stopping instances can | [ADR-0006](adr/0006-response-automation-levels.md) |
| Key-policy wildcards; no source conditions on EventBridge | Key policies require `Resource: "*"`; SNS docs | [ADR-0007](adr/0007-kms-key-policy-wildcards.md) |
| Playbook Lambda: exact grants, bound to the function, one CMK, dry-run first | Least privilege that a test keeps in step with the code | [ADR-0008](adr/0008-s3-playbook-lambda.md) |

## Harness fixes added
- `test_no_rule_excludes_principals_by_a_loose_arn_prefix`: the same loose-prefix mistake happened twice.
- `test_every_cloudtrail_rule_pins_its_event_source`: 7 rules matched on eventName alone.
- `tests/test_playbook_iam.py`: every S3 call in the playbook must be granted in Terraform, nothing else, with no wildcard actions.
- `test_read_only_attack_events_reach_the_rule`: a read-only attack sample requires `readonly_events: true`.
- `make test` uses `.venv` even when it is not activated (hooks and CI).

## Not measured yet
Detection coverage of the attack set, time to detect, time to remediate or contain, real AWS cost, SCP/IAM enforcement, and `TestEventPattern` agreement for the 68 fixture checks. All are TBD (not measured) until the sandbox run in [`runbook-deploy.md`](runbook-deploy.md).

## Next steps
1. The owner: confirm D10 (10 items, target 9), snapshot sharing alert-only, and the role-trust noise ([STATUS](STATUS.md)).
2. One-day sandbox deploy and teardown ([runbook](runbook-deploy.md)): `terraform plan`, the owner applies, run the attack set, measure detection and remediation time, tear down, check billing.
3. Issue [#4](https://github.com/inyunch/sentinelops/issues/4) (switch-off detections) and the remaining sandbox-only items in [#3](https://github.com/inyunch/sentinelops/issues/3).
4. Key and EC2 containment playbooks; Well-Architected review once deployed.

## Sandbox deploy (2026-12-10/11)
One deploy to the owner's sandbox, measured, then destroyed the same day ([`06-results.md`](06-results.md), "First sandbox deploy"). The owner ran every apply, destroy and Stratus detonate; the agent ran plan, the read-only checks and the measurements.

**What worked**
- The rules did what the offline tests said: 88 of 88 fixtures agreed with the real `TestEventPattern` API, and 5 of 5 Stratus techniques were detected.
- The playbook, once fixed: 5 of 5 remediated, detect median 6.8 s, remediate median 7 s, alert email median 24 s (n=5).
- The runbook's order (plan review, dry run, then remediation) turned the one real bug into a stopped dry run, not a broken bucket.

**What did not work**
- **IAM is invisible to moto.** The playbook role lacked `s3:ListBucket`, so HeadObject on a new evidence key returned 403, not 404, and every first event failed into the DLQ. All offline tests passed. Fixed test first (PR #12); lesson: any behavior that depends on IAM needs a policy test or a real-account check.
- **Short sessions.** The `aws login` session expired in the middle of the Stratus loop: one cleanup failed and left a shared snapshot until a manual cleanup, and two techniques never ran. The script now refreshes credentials before every detonate and cleanup (runbook step 4).
- **Windows Git Bash path conversion.** It rewrote a secret key containing `/` (every Python call failed its signature) and `/aws/lambda/...` arguments. Runbook prerequisite added ([harness log](harness-log.md)).
- **Manual deploys are noisy by design.** Applying as `sandbox-admin` fired the tamper rules, and Stratus prerequisites added 4 matches beyond the 5 attacks. Expected under the no-click-ops rule, but it is noise a real team would want routed through `terraform-ci`.
- **CI stopped mid-PR.** GitHub Actions stopped starting jobs (account billing or spending limit), so PR #12 relied on local `make verify-fast`.

**Still not measured:** the full 10-item attack set (ec2-get-password-data could have run on this trail but was left out; the steal-credentials item needs GuardDuty) and the real cost (Cost Explorer, after teardown).

Resume bullets drafted from these numbers: [`resume-bullets.md`](resume-bullets.md).
