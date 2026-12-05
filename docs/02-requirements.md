# SentinelOps — Requirements (spec)

Status: draft. Decisions marked **[default]** come from docs/research/01-domain.md recommendations; the owner to confirm.

## Scope
**POC (this branch):** detection-as-code rules with fixtures and a tested S3 Block Public Access playbook, runnable with no AWS account (moto) or against the AWS Emulator.
**Phase 2:** Terraform org baseline (4 accounts **[default]**, pure Terraform + ADR, no Control Tower **[default]**), key/EC2 playbooks, Stratus Red Team runs, Bedrock triage.
**Out of scope:** multi-Region, SIEM, DoS tests, pushing real keys anywhere.

## Functional requirements
- FR1 Each rule lives in `detections/<id>/` as `rule.yml` (id, title, severity, MITRE, Stratus technique, response, status), `pattern.json` (EventBridge), and `fixtures/positive_*.json` / `negative_*.json`.
- FR2 CI loads every rule and fails if metadata is missing, the id does not match the folder, or either fixture set is empty.
- FR3 Each positive fixture matches its pattern; each negative does not.
- FR4 The S3 playbook re-enables all four Block Public Access settings on the bucket named in the event.
- FR5 Playbooks default to dry-run; `DRY_RUN=false` is required to change anything.
- FR6 A bucket tagged `sentinelops:approved-public=true` is never changed.
- FR7 Evidence (before-state, tags, action, time) is written before any change, encrypted with the CMK when `EVIDENCE_KMS_KEY_ID` is set.
- FR8 A repeated event id does not act twice.
- FR9 An offline matcher operator the code does not support fails loudly, never silently matches.

## Acceptance criteria
- AC1 (FR2) Given a rule folder without negative fixtures, when tests run, then CI fails.
- AC2 (FR3) Given the 5 POC rules, when `make test` runs, then all positive fixtures match and all negatives do not.
- AC3 (FR3) Given AWS_ENDPOINT_URL is set, when tests run, then `TestEventPattern` agrees with every fixture result.
- AC4 (FR4, FR5) Given no DRY_RUN variable, when the playbook runs, then the bucket is unchanged and the action is `planned`.
- AC5 (FR4) Given DRY_RUN=false and a bucket without Block Public Access, then all four settings are true afterwards.
- AC6 (FR6) Given the allowlist tag, then the action is `skipped-allowlisted`, the bucket is unchanged, and evidence exists.
- AC7 (FR7) Given DRY_RUN=false, then the evidence object's `before` field records the pre-change state.
- AC8 (FR8) Given the same event twice, then the second returns `already-handled` and there is one evidence object.
- AC9 (FR9) Given a `cidr` operator, then the matcher raises ValueError.

## SLIs / SLOs (phase 2, measured in a sandbox; POC cannot measure these)
| SLI | SLO **[default]** | Error budget |
|---|---|---|
| Detection coverage of the chosen Stratus set | ≥ 80% of techniques alert | 1 in 5 may miss per run |
| MTTD (event → alert) | p90 < 15 min | 10% of detections over 15 min |
| MTTR S3 (alert → Block Public Access on) | p90 < 5 min | 10% over 5 min |
| False auto-remediation | 0 allowlisted buckets changed | none |

## Data, compliance, cost
- Data: CloudTrail management events, GuardDuty/Security Hub findings, playbook evidence. Retention: findings exported to Log Archive (Security Hub keeps 90 days).
- Compliance mapping: NIST CSF 2.0 Detect and Respond (05-threat-model.md).
- Monthly cap: $30 with Budgets alerts at 50/80/100% **[default]**.
