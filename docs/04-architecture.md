# SentinelOps — Architecture

```mermaid
flowchart LR
  subgraph Sandbox[Sandbox account]
    API[AWS API calls] --> CT[CloudTrail]
  end
  CT --> LA[(Log Archive S3 + KMS)]
  CT --> EB[EventBridge rules\nfrom detections/*/pattern.json]
  GD[GuardDuty / Security Hub CSPM\nSecurity Tooling account] --> EB
  EB --> PB[Lambda playbooks\nDRY_RUN · allowlist · evidence · idempotent]
  PB --> EV[(Evidence bucket\nLog Archive, CMK)]
  EB --> TR[Bedrock triage\nrecommend only] --> SNS[SNS / Slack]
  Git[detections/ in Git] -->|CI: fixtures + TestEventPattern| EB
```

## Options compared
| | A. Pure Terraform + Organizations (chosen, D2; ADR-0003) | B. Control Tower landing zone |
|---|---|---|
| Skill shown | IAM, SCPs, delegated admin written by hand | Mostly console-driven |
| Cost control | Config scope chosen per resource type | LZ 3.x records all resources continuously |
| Effort | Higher | Lower |
| Production fit | Fine for small orgs | Better for 10+ accounts |

**Accounts and Region:** 4 accounts (ADR-0003), `us-east-1` only (ADR-0004). **Detection services:** Security Hub CSPM (FSBP only), GuardDuty foundational + S3 Protection, Config on selected types (ADR-0005). **Response levels:** ADR-0006.

**Rule format:** Sigma-style `rule.yml` plus native `pattern.json` (chosen), rather than Sigma with a custom converter. No converter to maintain, and `TestEventPattern` tests the exact pattern that gets deployed. See ADR-0001.

**POC test backends:** moto in CI, the AWS Emulator on the owner's machine. Neither can prove IAM denials. See ADR-0002.

**POC built on this branch:** `src/sentinelops/pattern.py`, `rules.py`, `playbooks/s3_public_access.py`, plus 18 rules under `detections/` and the attack set in `detections/coverage.yml`. Terraform for the budget, the rules and the S3 playbook Lambda is in `infra/` (validated, not planned or deployed; ADR-0008).

Well-Architected review (docs/wa-review.md): TBD (run aws-well-architected-review once Terraform exists).
