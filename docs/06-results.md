# SentinelOps — Results (POC)

Evidence: `docs/evidence/verify-fast-2026-12-07.txt` (command `make verify-fast`, moto backend, Windows Git Bash, Python 3.12.10, 2026-12-07). Earlier runs: `verify-fast-2026-12-06.txt`, `poc-verify-fast.txt`.

| Requirement | Result | Evidence |
|---|---|---|
| AC1–AC2 rules + fixtures | 18 rules, 88 fixtures (48 positive, 40 negative), all pass the offline matcher; every rule has a NIST CSF 2.0 Detect/Respond ID; every CloudTrail rule pins its eventSource | test_detections.py |
| AC3 TestEventPattern agreement | **88 passed** against the real EventBridge `TestEventPattern` API (sandbox, 2026-12-11). Offline (`make verify-fast`) they still skip: moto does not implement it | test-event-pattern-2026-12-10.txt |
| AC4–AC8, AC6b S3 playbook | dry-run default, remediation, allowlist needs tag AND Terraform list, before-state evidence, idempotency, CMK evidence, resume after a failed remediation, events without an id rejected: pass | test_s3_playbook.py |
| AC14 playbook provenance, malformed events, CMK required | wrong source/account/eventName, malformed detail, missing CMK: rejected, nothing changed, RejectedEvents logged: pass | test_s3_playbook.py |
| AC15 playbook role = code | every S3 call granted, nothing extra, no wildcard action, evidence actions on the playbook prefix only: pass | test_playbook_iam.py |
| AC9 unsupported operator raises | pass | test_detections.py |
| AC10 attack set (D10) | 10 items defined; 9 map to rules that list them, 1 documented gap; all three playbooks exercised: pass | test_coverage.py |
| AC11 SCP-denied StopLogging matches | pass | cloudtrail-logging-stopped/fixtures/positive_3.json |
| AC12 labeled attack replay | 19 of 19 labeled checks on 18 real Splunk records, 10 rules; read-only rule state checked | test_replay.py |
| AC13 false-positive budget | 171 matches in 1,939,207 events (18 rules), all labeled; 1 false positive tuned | flaws-fp-budget.json, below |
| Totals | 197 passed, 88 skipped, ruff clean, checkov 111/0/16, tflint clean, gitleaks: no leaks | verify-fast-2026-12-07.txt |
| `make verify` (plan policies) | exit 0: verify-fast plus 11 conftest unit tests and 7 policy rules on a fresh 73-resource plan. The first run failed on the trail key's `kms:GenerateDataKey*`, which no ADR covered; ADR-0007 amended | verify-2026-12-11.txt |
| Issue #4 tamper detection | `lambda-playbook-modified` now also matches PutFunctionConcurrency, DeleteFunction*, RemovePermission and the partial-ARN function name; new `eventbridge-detection-rule-tampered` (any `sentinelops-*` rule) and `kms-key-disabled-or-policy-changed`; the offline matcher supports `$or`. All fixtures and `$or` tests failed first | test_detections.py |

Found during the POC: the matcher did not match an object pattern against an array of objects (EBS snapshot share). Fixed in code; the positive fixture caught it.

Third Codex round (2026-12-05, issues #2/#3 and the playbook Terraform): standard review no findings; adversarial IAM/Terraform pass 2 P1, both fixed test first: the playbook role's grants now require `lambda:SourceFunctionArn` (any Lambda given the role could otherwise skip the handler's checks), and the alert key no longer puts `aws:SourceAccount` on EventBridge (unsupported for EventBridge to encrypted SNS; every detection alert would have failed). `docs/evidence/codex-review-2026-12-05-round3.txt`.

Second Codex review (2026-12-05, after the replay and false-positive budget): 0 P0, 0 P1; one P2 (inline admin policies), already in issue #3 (`docs/evidence/codex-review-2026-12-05-round2.txt`).

Found in review (2026-12-05, Codex): look-alike CI roles evaded two rules, a failed remediation was later reported as handled, and five rules missed equivalent API calls. Each fix has a fixture or test that failed first (see the PR #1 comment).

## Labeled attack replay (Splunk attack_data)
Evidence: `tests/test_replay.py`, samples and source paths in `tests/replay/splunk/manifest.yml` (Apache-2.0, see ATTRIBUTION). Each real CloudTrail record is wrapped as EventBridge delivers it (`sentinelops.cloudtrail.to_eventbridge`) and run through the rule's pattern.

| Rule | Real attack samples | Result |
|---|---|---|
| s3-bucket-policy-changed | 2 × PutBucketAcl (AllUsers, AuthenticatedUsers), T1530 | both fire |
| cloudtrail-logging-stopped | StopLogging, DeleteTrail, UpdateTrail, T1562.008 | all fire |
| ebs-snapshot-shared-externally | snapshot shared with another account, T1537 | fires |
| ebs-snapshot-made-public | snapshot made public (fires); public grant removed (does not fire), T1537 | as labeled |
| ec2-password-data-requested | GetPasswordData, T1552 | fires (see below) |
| iam-backdoor-role-trust | CreateRole trusting another account, and `"AWS": "*"`, T1098.003 | both fire |
| ec2-ami-made-public / ec2-ami-shared-externally | AMI made public; AMI shared with another account, T1537 | as labeled (the public grant fires only the public rule) |
| kms-key-disabled-or-policy-changed | ScheduleKeyDeletion, DisableKey, PutKeyPolicy (fire); EnableKey (does not), T1486 | as labeled |
| lambda-playbook-modified | UpdateFunctionCode on another function, T1204 | does not fire, as labeled; shows CloudTrail logs `functionName` as passed (full ARN) |

No pattern missed a real event. The replay did find a deployment bug: `GetPasswordData` is read-only, and EventBridge delivers read-only CloudTrail events only to a rule in state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` ([AWS docs](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail-management.html)). The Terraform set every rule to `ENABLED`, so this rule would never have fired. Fixed: `readonly_events: true` in rule.yml sets that state (test first). The trail must also log read events: the trail added for #5 logs all management events, read and write.
No public sample exists for s3-block-public-access-removed, iam-admin-policy-attached, iam-key-quarantine-attached or ec2-instance-credentials-exfiltrated (a GuardDuty finding). No public sample exists for eventbridge-detection-rule-tampered or the new Lambda calls (checked 2026-12-07).

## False-positive budget on real-world noise (flaws.cloud)
Evidence: `docs/evidence/flaws-fp-budget.json` (command `make fp-budget`, 2026-12-05; archive sha256 `f26c2b8d…a96aa`; 20 chunks, **1,939,207 events**, 2017–2020; account id substituted into patterns as Terraform does). First run before tuning: `flaws-fp-budget-before-tuning.json`.
flaws.cloud is a public attack-training site, so its logs are mostly attackers. Labels come from reading the samples and the principal of every match: `backup`, `Level6` and the `flaws` instance role use credentials the game leaks on purpose (players attacking); `root` and `piper` are the owner building the site.

| Rule | Matches | True attack activity | Expected noise | False positive |
|---|---|---|---|---|
| s3-bucket-policy-changed | 48 | 19 (players) | 29 (owner making the level buckets public, log-bucket ACLs) | 0 |
| ec2-password-data-requested | 41 | 41 (all denied) | 0 | 0 |
| ebs-snapshot-shared-externally | 27 (was 28) | 27 (all denied or invalid) | 0 | **1, tuned out**: share with the account's own id |
| iam-backdoor-role-trust | 19 | 11 (all denied) | 8 (owner creating service and audit roles) | 0, see note |
| ebs-snapshot-made-public | 17 | 14 (all denied) | 3 (owner making the level 4 snapshot public) | 0 |
| cloudtrail-logging-stopped | 4 | 3 (all denied) | 1 (owner deleting a trail) | 0 |
| iam-admin-policy-attached | 1 | 0 | 1 (owner giving admin to a user) | 0 |
| iam-inline-policy-put (new, issue #3) | 14 | 7 (all denied) | 7 (owner adding role and user policies) | 0 |
| s3-block-public-access-removed, iam-key-quarantine-attached, s3-account-public-access-block-changed, ec2-ami-made-public, ec2-ami-shared-externally, lambda-playbook-modified, eventbridge-detection-rule-tampered, kms-key-disabled-or-policy-changed | 0 | – | – | – |
| ec2-instance-credentials-exfiltrated, guardduty-iam-credential-finding | n/a | GuardDuty findings, not in CloudTrail | – | – |

Total: 171 alerts in 1.94M events (2017–2020): 122 attack activity, 49 expected noise, 0 false positives after tuning. Re-run 2026-12-07 with all 18 rules (issue #4): same 171 matches, 0 for the 2 new rules and the extended Lambda rule. Re-run 2026-12-05 with 16 rules: the 10 earlier rules kept their counts after every CloudTrail rule was pinned to its eventSource (issue #3), and of the 6 new rules only iam-inline-policy-put matched. "Expected noise" is owner admin work that the rule describes correctly; in SentinelOps the same changes come from `terraform-ci`, which the rules exclude, so a manual one is worth an alert (no click-ops).
Tuned, test first: `ebs-snapshot-shared-externally` now ignores shares with the account itself (`detections/ebs-snapshot-shared-externally/fixtures/negative_3.json`).
Not tuned, with reason (issue #3): `iam-backdoor-role-trust` also fires on roles that trust only a service (EC2, Lambda). That is a manual role change, which breaks the no-click-ops rule.

## First sandbox deploy (2026-12-10/11 UTC, runbook-deploy.md steps 1–3)
Account: The owner's personal sandbox, us-east-1, applied by the IAM user `sandbox-admin`. Plan and apply: 73 added, 0 changed, 0 destroyed. After apply: trail logging, 18 rules enabled (`ec2-password-data-requested` with `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`), tags present.

| Check | Result | Evidence |
|---|---|---|
| TestEventPattern, every fixture (step 2b) | 88 passed against the real API | test-event-pattern-2026-12-10.txt |
| Dry run (step 3a) | first attempt **failed**: HeadObject 403 (role lacked `s3:ListBucket`, so S3 hid the missing key), 3 retries, event to the DLQ. Fixed test first (PR #12). Rerun: evidence `action=planned`, `dry_run=true`, bucket unchanged | playbook-dry-run-2026-12-10.txt |
| Remediation (steps 3b/3c), n=5 | 5 of 5 remediated, all four settings back to true. **Time to detect** (CloudTrail EventTime → Lambda START): median 6.8 s, max 9.5 s. **Time to remediate** (delete EventTime → playbook's PutBucketPublicAccessBlock EventTime): median 7 s, max 12 s. n=5, so no p90. MatchedEvents 5, FailedInvocations 0, RejectedEvents 0 | playbook-remediation-2026-12-10.txt |
| Alert email latency (step 3c), n=5 | CloudTrail eventTime → final Received header at the mailbox: 13, 37, 24, 16, 27 s; **median 24 s, max 37 s**, all under 60 s. End to end: CloudTrail → EventBridge → SNS → SES → Microsoft 365. Received times read from the mailbox headers by an AI assistant session | alert-latency-2026-12-10.txt |
| Attack set (step 4), Stratus Red Team | **5 of 5 techniques detected** (iam-create-admin-user, iam-backdoor-role, ec2-share-ebs-snapshot, s3-backdoor-bucket-policy, cloudtrail-stop); with the 3b Block Public Access event, **6 of 6 D10 items run**. 4 more matches came from Stratus prerequisites and cleanup (real manual changes, not false positives). FailedInvocations 0. A first attempt stopped when the session credentials expired; the leftover shared snapshot was cleaned up and the two techniques rerun | stratus-attack-set-2026-12-11.txt |
| Teardown (step 6) | destroyed the same day (2026-12-11 ~20:37Z): no rules, Lambda, buckets, logs, queue, topic, budget, role or trail left; the 3 keys PendingDeletion (not billed); only the state bucket kept. Real cost (Cost Explorer, 2026-12-14, estimated): $0.075 gross for the deploy (KMS $0.073, S3 $0.002), $0.00 net after account credits; ~$0.000001/day after teardown | teardown-2026-12-11.txt, cost-explorer-2026-12-14.txt |
| Tamper alerts (step 3d) | `lambda-playbook-modified` matched 3 (Put/DeleteFunctionConcurrency + the manual apply's UpdateFunctionConfiguration); `eventbridge-detection-rule-tampered` matched 1 (DisableRule; EnableRule does not match, as designed); `terraform plan` after: no changes | tamper-alerts-2026-12-10.txt |

Time to detect is event → playbook start; alert latency is event → email in the mailbox. n=5, one night, one region, one mail provider: no p90.

Not run, or not measurable, in this run (4 of the 10 D10 items): **#8 ec2-get-password-data was measurable but not run** (the trail logs read management events and the rule has the read-only state; the runbook wrongly listed it as unmeasurable, corrected 2026-12-11); #2 ec2-steal-instance-credentials needs GuardDuty (not deployed); #3 the quarantine-policy attach is made only by AWS (its fixtures passed TestEventPattern in step 2b); #9 ec2-enumerate-from-instance is the documented gap. So the full 10-item target (≥ 9 of 10) is still unmeasured.

## Not measured yet
The full 10-item attack set and IAM/SCP enforcement: TBD (not measured). The month's final (non-estimated) cost: re-check Cost Explorer after 2027-01-01.
