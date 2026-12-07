# SentinelOps — Cost model

Source: docs/research/01-domain.md section 2 (official pricing pages, Nov 2026, some via secondary blogs). Re-check with the AWS Pricing MCP server or the Pricing Calculator before phase 2. Nothing below is measured.

**POC cost: $0.** It runs on moto or the AWS Emulator; no AWS account is used.

## Unit cost
Unit = one protected sandbox account-month (1 Region). Fixed cost dominates; the cost per account falls as accounts are added.

## Scenarios (phase 2, 4 accounts, 1 Region)
| Driver | Low (idle, suspended between demos) | Medium (idle, always on) | High (demo month with Stratus runs) |
|---|---|---|---|
| CloudTrail org trail (first copy free) + 3 KMS CMKs (trail, alert topic, S3 playbook; $1/month each, ADR-0008) | $3 | $3 | $3 |
| GuardDuty foundational + S3 Protection | ~$1 | ~$3 | ~$5 |
| Security Hub CSPM, FSBP only | <$1 | ~$1–2 | ~$2 |
| Config, selected types, continuous | ~$1 | $1–5 | ~$5 |
| Lambda, EventBridge, S3 evidence, playbook logs and DLQ | ~$0 | ~$0 | <$1 |
| **Total (estimate, sum of rows)** | **~$5–6** | **~$8–13** | **~$16** |

Assumptions: one Region (`us-east-1`, D4); Security Hub CSPM only, no Essentials (D3, decided 2026-12-04, because its Config recorder cannot be stopped); no data events, CloudTrail Lake, or CloudWatch Logs copy; GuardDuty Runtime, EKS, RDS and Malware off; Config limited to S3 buckets, EC2 instances and security groups, and IAM users, roles and policies (D6).
Continuous billers: GuardDuty, Config recorder, Security Hub CSPM periodic checks, KMS key ($1/month each), Log Archive S3 storage. Per-use only: Lambda, EventBridge, Bedrock. Between demos, suspend GuardDuty and stop the recorder (history is kept); never disable GuardDuty, which deletes findings.
Cap: $30/month; at 100% of budget, run the suspend runbook.
