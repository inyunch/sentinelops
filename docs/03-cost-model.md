# SentinelOps — Cost model

Source: docs/research/01-domain.md section 2 (official pricing pages, Nov 2026, some via secondary blogs). Re-check with the AWS Pricing MCP server or the Pricing Calculator before phase 2. Nothing below is measured.

**POC cost: $0.** It runs on moto or the AWS Emulator; no AWS account is used.

## Unit cost
Unit = one protected sandbox account-month (1 Region). Fixed cost dominates; the cost per account falls as accounts are added.

## Scenarios (phase 2, 4 accounts, 1 Region)
| Driver | Low (idle, suspended between demos) | Medium (idle, always on) | High (demo month + Essentials trial) |
|---|---|---|---|
| CloudTrail org trail (first copy free) + 1 KMS CMK | $1 | $1 | $1 |
| GuardDuty foundational + S3 Protection | ~$1 | ~$3 | ~$5 |
| Security Hub CSPM, FSBP only | <$1 | ~$1–2 | ~$2 |
| Security Hub Essentials ($3.75 per resource unit) | $0 | $0 | ~$4–8 (trial may be $0) |
| Config, selected types, continuous | ~$1 | $1–5 | ~$5 |
| Lambda, EventBridge, S3 evidence | ~$0 | ~$0 | <$1 |
| **Total (estimate)** | **~$5** | **~$10–15** | **~$20** |

Assumptions: one Region; no data events, CloudTrail Lake, or CloudWatch Logs copy; GuardDuty Runtime, EKS, RDS and Malware off; Config limited to selected resource types.
Continuous billers: GuardDuty, Config recorder, KMS key. Between demos, suspend GuardDuty and stop the recorder (history is kept); never disable GuardDuty, which deletes findings.
Cap: $30/month; at 100% of budget, run the suspend runbook.
