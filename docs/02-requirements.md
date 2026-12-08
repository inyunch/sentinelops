# SentinelOps — Requirements (spec)

Status: draft. Every former **[default]** is now decided: see the decision table in `docs/01-prfaq.md` (2026-12-04). Decision numbers (D1–D10) refer to that table.

## Scope
**POC (this branch):** detection-as-code rules with fixtures, the attack-set definition, and a tested S3 Block Public Access playbook, runnable with no AWS account (moto) or against the AWS Emulator.
**Phase 2:**
- Terraform org baseline: 4 accounts (management, Security Tooling, Log Archive, sandbox) (D1), pure Terraform + Organizations with an ADR, no Control Tower (D2).
- One Region, `us-east-1`; an SCP denies all other Regions, with exemptions for global services (D4).
- Security Hub CSPM with the FSBP standard only; no Security Hub Essentials (D3).
- GuardDuty foundational + S3 Protection only (D5).
- Config: continuous recording of S3 buckets, EC2 instances and security groups, and IAM users, roles and policies only; IAM types in the home Region only (D6).
- Key and EC2 playbooks, Stratus Red Team runs, Bedrock triage, budget alert.

**Out of scope:** multi-Region, SIEM, Security Hub Essentials, GuardDuty Runtime/EKS/RDS/Malware, threshold or sequence rules, DoS tests, pushing real keys anywhere.

## Functional requirements
- FR1 Each rule lives in `detections/<id>/` as `rule.yml` (id, title, severity, MITRE, Stratus technique, response, status, NIST CSF 2.0 Detect/Respond IDs), `pattern.json` (EventBridge), and `fixtures/positive_*.json` / `negative_*.json` (D9).
- FR2 CI loads every rule and fails if metadata is missing, the id does not match the folder, or either fixture set is empty.
- FR3 Each positive fixture matches its pattern; each negative does not.
- FR4 The S3 playbook re-enables all four Block Public Access settings on the bucket named in the event.
- FR5 Playbooks default to dry-run; `DRY_RUN=false` is required to change anything.
- FR6 A bucket is exempt only if it is tagged `sentinelops:allow-public=true` **and** listed in `ALLOWLISTED_BUCKETS`, which Terraform sets. Neither alone exempts it (D8).
- FR7 Evidence (before-state, tags, action, time) is written before any change, encrypted with the CMK when `EVIDENCE_KMS_KEY_ID` is set.
- FR8 A repeated event id does not act twice.
- FR9 An offline matcher operator the code does not support fails loudly, never silently matches.
- FR10 `detections/coverage.yml` defines the attack set (D10): 8 Stratus techniques + 2 synthetic events, target 9 detected. Each item names a rule that lists it, or is marked as an expected gap with a reason.
- FR11 Response levels (D8): S3 public access is auto-remediated; leaked keys (deny policy + tag) and compromised EC2 (snapshot, then two-step isolation) are contained automatically and wait for human approval before anything destructive. All other rules alert only.
- FR12 Rules are replayed against real data: labeled attack CloudTrail (Splunk attack_data, `tests/replay/`) and real-world noise (flaws.cloud, `make fp-budget`). A rule that must see a read-only call sets `readonly_events: true`, which deploys it in state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`.
- FR13 The S3 playbook acts only on the event its rule delivers (source `aws.s3`, eventName `DeleteBucketPublicAccessBlock`, account `EXPECTED_ACCOUNT_ID`), refuses to act without the evidence CMK, and logs every rejection as the `RejectedEvents` metric. Its Terraform role grants exactly the S3 calls the code makes (issue #2, ADR-0008).

## Acceptance criteria
- AC1 (FR2) Given a rule folder without negative fixtures or without `nist_csf`, when tests run, then CI fails.
- AC2 (FR3) Given every rule under `detections/` (18 as of 2026-12-07), when `make test` runs, then all positive fixtures match and all negatives do not.
- AC3 (FR3) Given AWS_ENDPOINT_URL is set, when tests run, then `TestEventPattern` agrees with every fixture result.
- AC4 (FR4, FR5) Given no DRY_RUN variable, when the playbook runs, then the bucket is unchanged and the action is `planned`.
- AC5 (FR4) Given DRY_RUN=false and a bucket without Block Public Access, then all four settings are true afterwards.
- AC6 (FR6) Given the allowlist tag and the bucket in `ALLOWLISTED_BUCKETS`, then the action is `skipped-allowlisted`, the bucket is unchanged, and evidence exists.
- AC6b (FR6) Given only the tag, or only the list entry, or the old POC tag `sentinelops:approved-public`, then the bucket is remediated.
- AC7 (FR7) Given DRY_RUN=false, then the evidence object's `before` field records the pre-change state.
- AC8 (FR8) Given the same event twice, then the second returns `already-handled` and there is one evidence object.
- AC9 (FR9) Given a `cidr` operator, then the matcher raises ValueError.
- AC10 (FR10) Given `coverage.yml`, then the set equals D10, every non-gap item maps to a rule that lists it, each of the three playbooks is exercised, and gaps leave room for the target.
- AC11 (FR3) Given a `StopLogging` call denied by the SCP (errorCode AccessDenied), then `cloudtrail-logging-stopped` matches it.
- AC12 (FR12) Given each labeled Splunk sample in `tests/replay/splunk/manifest.yml`, then its rule matches it exactly as labeled, and a rule whose sample is read-only sets `readonly_events: true`.
- AC13 (FR12) Given the flaws.cloud logs, when `make fp-budget` runs, then every match is labeled in 06-results as attack activity, expected noise or false positive, and each false positive is tuned test-first or has a written reason.
- AC14 (FR13) Given an event with the wrong source, eventName or account, a malformed event, or `DRY_RUN=false` without the CMK, then the playbook raises, changes nothing, and logs `RejectedEvents`.
- AC15 (FR13) Given the playbook code, then every S3 call it makes is granted in `infra/modules/playbook_s3`, nothing else is, and no action is a wildcard.

## SLIs / SLOs (phase 2, measured in a sandbox; the POC cannot measure these)
| SLI | SLO (D10) | Error budget |
|---|---|---|
| Detection coverage of the 10-item attack set | ≥ 9 of 10 detected per run | 1 miss per run |
| MTTD (event → alert) | p90 < 15 min | 10% of detections over 15 min |
| MTTR (alert → remediated or contained), all three playbooks; approval time not counted | p90 < 5 min | 10% over 5 min |
| False auto-remediation | 0 allowlisted buckets changed | none |

## Data, compliance, cost
- Data: CloudTrail management events, GuardDuty/Security Hub findings, playbook evidence. Findings are exported to Log Archive so history outlives the 90-day service limit. Log Archive uses Object Lock in governance mode with a short retention period, so the sandbox can be torn down (retention value: set with the Terraform).
- Compliance mapping: NIST CSF 2.0 Detect and Respond (`nist_csf` in every rule; 05-threat-model.md).
- Monthly cap: $30, with Budgets alerts at 50/80/100% and a suspend/stop runbook (D7).
