# SentinelOps — Well-Architected review (sandbox stack, 2026-12-12)

**Scope:** `infra/envs/sandbox` as deployed on 2026-12-10/11 (73 resources, one account, us-east-1) and the S3 playbook. Phase 2 parts (organization, SCPs, GuardDuty, Security Hub, Config, other playbooks) are not built, so they are judged only where their absence is a risk today.
**Method:** a manual pass over the six pillars, by an AI assistant. The `aws-well-architected-review` skill named in the project rules is not installed on this machine, and no Well-Architected Tool workload was created. Every finding cites the Terraform, a test, or a measured result in [`06-results.md`](06-results.md). Risk: **High** = an issue is opened; Medium / Low = recorded here.

## Summary
| Pillar | High | Medium | Low |
|---|---|---|---|
| Security | 1 | 3 | 0 |
| Reliability | 1 | 2 | 0 |
| Operational excellence | 0 | 2 | 1 |
| Performance efficiency | 0 | 0 | 1 |
| Cost optimization | 0 | 0 | 1 |
| Sustainability | 0 | 0 | 1 |

## Security
- **SEC-1 (High): activity outside us-east-1 is invisible.** The trail is single-Region (`is_multi_region_trail = false`, ADR-0004) and the Region-deny SCP that makes that safe is phase 2. An attacker with stolen keys can create resources in another Region with no CloudTrail record that EventBridge here sees and no alert. Global services (IAM, STS) are logged (`include_global_service_events = true`). Fix: a Region-deny SCP (phase 2), or until then a multi-Region trail with a rule on the default bus of each enabled Region, or GuardDuty in all Regions. Issue opened.
- **SEC-2 (Medium): evidence bucket reads and writes are not logged.** No server access logs (CKV_AWS_18 skipped) and the trail records management events only, no S3 data events. The skip reason used to say data events covered the bucket; that was wrong and is corrected. Deletion is limited by versioning and the role grants (`EvidenceObjects` has no delete), but a read by another principal in the account would leave no trace. Fix: S3 data events for the evidence bucket only (small cost), or access logs to the Log Archive account (D1).
- **SEC-3 (Medium): deploys run as an admin IAM user.** Every apply and destroy ran as `sandbox-admin` (AdministratorAccess), and the tamper rules exclude a `terraform-ci` role that does not exist yet, so every deploy alerts (3d: the apply's UpdateFunctionConfiguration matched). Short-lived `aws login` credentials and MFA keep the risk down. Fix: the planned OIDC `terraform-ci` role with a scoped policy (AGENTS.md: OIDC only), then route deploys through it.
- **SEC-4 (Medium): trail log decryption is account-wide.** `AccountPrincipalsDecryptLogs` lets any principal in the account with `kms:Decrypt` read the logs (AWS's default CloudTrail key pattern). In one account with one admin this is acceptable; in phase 2 the logs move to the Log Archive account.
- **Good:** customer-managed keys everywhere; buckets private, versioned, TLS-only; the playbook role has exact grants bound to the function (`tests/test_playbook_iam.py`); the plan policies now enforce tags, private CMK buckets and the ADR-0007 wildcard list (`policy/`, `make verify`).

## Reliability
- **REL-1 (High): playbook failures are silent.** The Lambda has a DLQ and the playbook target retries up to 10 times, but nothing alarms on DLQ depth, Lambda `Errors`, or the rule's `FailedInvocations`. In the first dry run (2026-12-11 03:48Z) the playbook failed 3 times and the event sat in the DLQ; the only signal was the absence of an evidence file, found because the runbook checked for it. In production the bucket would stay public with nobody told. Fix: CloudWatch alarms on `ApproximateNumberOfMessagesVisible > 0` (DLQ), Lambda `Errors > 0`, and `FailedInvocations > 0` for every rule, each to the alert topic. Issue opened.
- **REL-2 (Medium): failed alert deliveries are dropped.** The 18 alert targets (`infra/modules/detections`) have no `dead_letter_config`; EventBridge retries for up to 24 hours and then drops the event. During the run FailedInvocations was 0, so this is untested, not observed. Fix: a DLQ on the alert targets, covered by the REL-1 alarm.
- **REL-3 (Medium): one alert channel.** One email subscription on one topic. A mailbox filter or a bounced address silences every alert; SNS email delivery is not monitored. Fix: a second subscriber (chat webhook or second address), and the `NumberOfNotificationsFailed` metric in the REL-1 alarms.
- **Good:** the playbook is idempotent (one evidence object per event id, done tag after success, resume on retry), measured: 5 of 5 remediated, median 7 s.

## Operational excellence
- **OPS-1 (Medium): CI cannot check the plan.** CI runs fmt, tflint, checkov, tests and gitleaks, but not `terraform plan` or the conftest policies, because it has no AWS role; `make verify` runs them only locally. CI was also blocked by GitHub billing on PR #12. Fix: the OIDC plan-only role, then `make verify` in CI.
- **OPS-2 (Medium): runbook steps depend on short sessions.** The `aws login` session expired in the middle of the Stratus run and left a shared snapshot until a manual cleanup. Fixed in the runbook (fresh credentials before every detonate and cleanup); a `make` target would make it repeatable.
- **OPS-3 (Low): no dashboard.** Results were read with CLI commands (`06-results.md`). A CloudWatch dashboard for MatchedEvents, playbook duration and DLQ depth would make a demo and an incident faster.

## Performance efficiency
- **PERF-1 (Low):** measured detect median 6.8 s, remediate median 7 s, alert email median 24 s (n=5), far inside the 15 min / 5 min targets. The 128 MB Lambda ran in about 1 s warm and 3.4 s cold. No change needed.

## Cost optimization
- **COST-1 (Low):** estimated under $0.15 per day, mostly the 3 KMS keys; a $30 budget with 50/80/100% alerts exists in Terraform. The real cost is read from Cost Explorer after teardown ([`06-results.md`](06-results.md)). If the stack stays up long term, the keys are about $3 a month.

## Sustainability
- **SUS-1 (Low):** serverless and event-driven, nothing runs idle; the stack was destroyed the same day and logs expire (trail 7 days, demo bucket 1 day).

## Issues opened (High)
- SEC-1: https://github.com/inyunch/sentinelops-public/issues/2
- REL-1: https://github.com/inyunch/sentinelops-public/issues/1
