# SentinelOps

[![ci](https://github.com/inyunch/sentinelops/actions/workflows/ci.yml/badge.svg)](https://github.com/inyunch/sentinelops/actions/workflows/ci.yml)

> AWS security baseline with detection-as-code and automated response, built test-first.
>
> Status: proof of concept. Detection rules, the S3 playbook and the Terraform are built and tested offline, and were deployed once to a sandbox account (2026-12-11): the S3 playbook's detection and remediation time are measured (n=5). Attack-set coverage is partly measured (6 of 6 items run were detected) and the deploy's real cost was $0.075 gross (see Cost).

## Business problem
Misconfigurations and leaked credentials are common entry points for cloud breaches, and a small team cannot triage every alert. SentinelOps turns the high-risk ones into tested detection rules, fixes the safest case (a bucket losing its Block Public Access) automatically, and keeps evidence of every action.

## Metric
| Metric | Target (phase 2, sandbox) | Status |
|---|---|---|
| Detection coverage of the 10-item attack set (8 Stratus Red Team techniques + 2 scripted events) | ≥ 9 of 10 per run | 6 of 6 items run were detected (5 Stratus techniques + the scripted S3 event, sandbox, 2026-12-11); 7 of the 10 were measurable, ec2-get-password-data was not run; full 10-item run TBD (not measured) |
| Mean time to detect (event → alert) | p90 < 15 min | Event → playbook start: median 6.8 s, max 9.5 s (S3 playbook, n=5, sandbox). Event → alert email: median 24 s, max 37 s (n=5) |
| Mean time to remediate or contain | p90 < 5 min | median 7 s, max 12 s (S3 playbook, n=5, sandbox; p90 needs more runs) |
| False positives on real-world CloudTrail noise | 0 after tuning | **0 of 171 alerts** on 1.94M events (measured offline, below) |
| False auto-remediation of an allowlisted bucket | 0 | 0 in tests (moto) |

Decisions behind these targets: [`docs/01-prfaq.md`](docs/01-prfaq.md), requirements: [`docs/02-requirements.md`](docs/02-requirements.md).

## Architecture
```mermaid
flowchart LR
  subgraph Git[Git repo]
    R[detections/*/rule.yml + pattern.json<br/>+ positive/negative fixtures]
  end
  R --> CI[CI: fixtures, real-data replay,<br/>checkov, gitleaks]
  CI -->|Terraform: one EventBridge rule per rule| EB
  subgraph AWS[Sandbox account, us-east-1]
    API[AWS API calls] --> CT[CloudTrail trail<br/>single-Region, CMK bucket]
    GD[GuardDuty findings<br/>phase 2, not built] --> EB
    CT --> EB[EventBridge rules]
    EB --> SNS[SNS alert topic<br/>CMK-encrypted]
    EB -->|Block Public Access removed| PB[S3 playbook Lambda<br/>dry-run first, allowlist,<br/>provenance check]
    PB --> EV[(Evidence bucket<br/>versioned, CMK)]
    PB -->|re-enable all 4 settings| S3[(Target bucket)]
    B[AWS Budgets $30<br/>50/80/100%] --> SNS
  end
```
- **Rules as code:** each rule is a Sigma-style `rule.yml` (MITRE, NIST CSF 2.0, response level) plus the exact EventBridge pattern that gets deployed ([ADR-0001](docs/adr/0001-detection-rule-format.md)).
- **Response levels:** auto-fix only for S3 Block Public Access (built); everything else alerts. Containing keys and instances, then waiting for approval, is designed but not built ([ADR-0006](docs/adr/0006-response-automation-levels.md)).
- **Tamper alerts:** turning the playbook off (throttle, delete, unhook), disabling or retargeting any `sentinelops-*` rule, or disabling a KMS key outside `terraform-ci` raises an alert ([#4](https://github.com/inyunch/sentinelops/issues/4)).
- **Playbook Lambda:** least-privilege role bound to the function, dedicated CMK, starts in dry-run ([ADR-0008](docs/adr/0008-s3-playbook-lambda.md)).
- **Scope:** built so far: one sandbox account. Designed: 4 accounts in plain Terraform ([ADR-0003](docs/adr/0003-accounts-and-terraform.md)), one Region ([ADR-0004](docs/adr/0004-single-region.md)), detection services chosen for cost ([ADR-0005](docs/adr/0005-detection-services-scope.md)).
- Full design and options compared: [`docs/04-architecture.md`](docs/04-architecture.md); threat model: [`docs/05-threat-model.md`](docs/05-threat-model.md).

## How to run
Local only, no AWS account or credentials. Tests use [moto](https://github.com/getmoto/moto).

```bash
make setup                   # Python venv + test dependencies
make verify-fast             # ruff, pytest, terraform fmt + tflint + checkov (if installed), gitleaks
make fp-budget               # optional: downloads ~240 MB of public CloudTrail logs into data/ (git-ignored)
```
`make` uses `.venv` automatically; to run `pytest` by hand, activate it first (`. .venv/bin/activate`, or `. .venv/Scripts/activate` in Git Bash on Windows). To also check every rule with AWS's own `TestEventPattern`, use the AWS Emulator: [`docs/run-with-aws-emulator.md`](docs/run-with-aws-emulator.md). Deploying to a sandbox account: [`docs/runbook-deploy.md`](docs/runbook-deploy.md).

### 2-minute demo
```bash
make setup && make verify-fast
```
Expected output, excerpt from [`docs/evidence/verify-fast-2026-12-07.txt`](docs/evidence/verify-fast-2026-12-07.txt):
```
All checks passed!
197 passed, 88 skipped in 14.84s
terraform scan results:
Passed checks: 111, Failed checks: 0, Skipped checks: 16
INF no leaks found
exit=0
```
The 88 skipped tests are the `TestEventPattern` checks, one per fixture,, which need the AWS Emulator or an account. Then, to see a rule fire on real attack data:
```bash
.venv/bin/python -m pytest -q tests/test_replay.py   # Windows: .venv/Scripts/python
```
And the false-positive scan (streams the archive one chunk at a time); excerpt from [`docs/evidence/flaws-fp-budget.json`](docs/evidence/flaws-fp-budget.json):
```
"command": "make fp-budget",
"chunks_scanned": 20,
"events_scanned": 1939207,
```

## Cost
**Running the POC costs $0** (everything runs locally). Phase 2 in a sandbox account, **estimates only, not measured** ([`docs/03-cost-model.md`](docs/03-cost-model.md), AWS pricing pages, Nov 2026):

| Scenario | Estimate per month |
|---|---|
| Idle, services suspended between demos | ~$5–6 |
| Idle, always on | ~$8–13 |
| Demo month with Stratus Red Team runs | ~$16 |

A $30 AWS Budgets alert (50/80/100%) is in Terraform. Per-day cost for a one-day deploy: [`docs/runbook-deploy.md`](docs/runbook-deploy.md).

**Measured:** the one-day sandbox deploy (apply 2026-12-10, destroy 2026-12-11) cost **$0.075 gross** (KMS $0.073, S3 $0.002), $0.00 net after account credits, ~$0.000001/day after teardown. Source: AWS Cost Explorer, queried 2026-12-14, amounts still estimated by AWS ([evidence](docs/evidence/cost-explorer-2026-12-14.txt)).

## Results
Measured offline from 2026-12-05 to 2026-12-07, and in one sandbox deploy on 2026-12-11. Each number links to its evidence. The full 10-item attack set is **TBD (not measured)**.

| Result | Number | Data | Evidence |
|---|---|---|---|
| Test suite | 197 passed, 88 skipped, checkov 111 passed / 0 failed | moto (simulated AWS) | [verify-fast output](docs/evidence/verify-fast-2026-12-07.txt) |
| Rules and fixtures | 18 rules, 88 fixtures (48 positive, 40 negative), all as expected | **synthetic** events written for each rule | [`detections/`](detections), [`tests/test_detections.py`](tests/test_detections.py) |
| Labeled attack replay | 19 of 19 labeled checks pass on 18 recorded CloudTrail events, 10 rules | **simulated** attacks recorded by Splunk ([attack_data](https://github.com/splunk/attack_data), Apache-2.0) | [manifest](tests/replay/splunk/manifest.yml), [`tests/test_replay.py`](tests/test_replay.py) |
| False-positive budget | 171 alerts in 1,939,207 events (18 rules): 122 attack activity, 49 expected admin noise, **0 false positives** after 1 rule fix | real CloudTrail from flaws.cloud, a public attack-training site | [`flaws-fp-budget.json`](docs/evidence/flaws-fp-budget.json), [labels](docs/06-results.md#false-positive-budget-on-real-world-noise-flawscloud) |
| TestEventPattern on real AWS | 88 of 88 fixtures agree with the real EventBridge API | sandbox deploy | [output](docs/evidence/test-event-pattern-2026-12-10.txt) |
| S3 playbook in AWS | 5 of 5 remediated; detect median 6.8 s (max 9.5 s), remediate median 7 s (max 12 s), n=5 | real API calls in a sandbox account | [timings](docs/evidence/playbook-remediation-2026-12-10.txt), [dry run](docs/evidence/playbook-dry-run-2026-12-10.txt) |
| Alert email latency | CloudTrail event → mailbox: median 24 s, max 37 s, n=5 | real alert emails (SNS → Outlook) | [output](docs/evidence/alert-latency-2026-12-10.txt) |
| Attack set (Stratus Red Team) | 5 of 5 techniques detected; 6 of 6 items run, with the S3 event | real attack API calls in a sandbox account | [output](docs/evidence/stratus-attack-set-2026-12-11.txt) |
| Real cost of the deploy | $0.075 gross, $0.00 net after credits | AWS Cost Explorer, estimated, 2026-12-14 | [output](docs/evidence/cost-explorer-2026-12-14.txt) |
| Tamper alerts in AWS | playbook throttle and rule disable both matched | sandbox deploy | [output](docs/evidence/tamper-alerts-2026-12-10.txt) |
| Bug found by the deploy | playbook role lacked `s3:ListBucket`, so every first event failed with 403 (moto does not enforce IAM); fixed test first | sandbox deploy | [PR #12](https://github.com/inyunch/sentinelops/pull/12) |
| Bugs caught before deploy | e.g. a read-only rule that could never fire, alerts blocked by a KMS condition, a role usable by any Lambda | replay and Codex reviews | [`docs/06-results.md`](docs/06-results.md), [Codex round 3](docs/evidence/codex-review-2026-12-05-round3.txt) |

Full results and labels: [`docs/06-results.md`](docs/06-results.md). Retrospective: [`docs/07-retro.md`](docs/07-retro.md).

## Next steps (Phase 2, not built yet)
1. Run the full 10-item attack set (ec2-get-password-data can run on today's trail; the rest needs GuardDuty) and report coverage (target ≥ 9 of 10).
2. Not built yet: the 4-account organization with SCPs and an RCP; GuardDuty, Security Hub CSPM and Config; the key and EC2 containment playbooks; Bedrock triage notes; running the conftest plan policies in CI (today `make verify` runs them locally, because CI has no AWS credentials to plan).

Current state and open decisions: [`docs/STATUS.md`](docs/STATUS.md).
