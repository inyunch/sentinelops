# SentinelOps

[![ci](https://github.com/inyunch/sentinelops/actions/workflows/ci.yml/badge.svg)](https://github.com/inyunch/sentinelops/actions/workflows/ci.yml)

> AWS security baseline with detection-as-code and automated response, built test-first.
>
> Status: proof of concept. Detection rules, the S3 playbook and the Terraform are built and tested offline. Nothing has been deployed to AWS yet, so detection time, remediation time and cost are **not measured** (see Results).

## Business problem
Misconfigurations and leaked credentials are common entry points for cloud breaches, and a small team cannot triage every alert. SentinelOps turns the high-risk ones into tested detection rules, fixes the safest case (a bucket losing its Block Public Access) automatically, and keeps evidence of every action.

## Metric
| Metric | Target (phase 2, sandbox) | Status |
|---|---|---|
| Detection coverage of the 10-item attack set (8 Stratus Red Team techniques + 2 scripted events) | ≥ 9 of 10 per run | TBD (not measured) |
| Mean time to detect (event → alert) | p90 < 15 min | TBD (not measured) |
| Mean time to remediate or contain | p90 < 5 min | TBD (not measured) |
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
    API[AWS API calls] --> CT[CloudTrail]
    GD[GuardDuty findings] --> EB
    CT --> EB[EventBridge rules]
    EB --> SNS[SNS alert topic<br/>CMK-encrypted]
    EB -->|Block Public Access removed| PB[S3 playbook Lambda<br/>dry-run first, allowlist,<br/>provenance check]
    PB --> EV[(Evidence bucket<br/>versioned, CMK)]
    PB -->|re-enable all 4 settings| S3[(Target bucket)]
    B[AWS Budgets $30<br/>50/80/100%] --> SNS
  end
```
- **Rules as code:** each rule is a Sigma-style `rule.yml` (MITRE, NIST CSF 2.0, response level) plus the exact EventBridge pattern that gets deployed ([ADR-0001](docs/adr/0001-detection-rule-format.md)).
- **Response levels:** auto-fix only for S3 Block Public Access; keys and instances are contained and wait for approval; everything else alerts ([ADR-0006](docs/adr/0006-response-automation-levels.md)).
- **Playbook Lambda:** least-privilege role bound to the function, dedicated CMK, starts in dry-run ([ADR-0008](docs/adr/0008-s3-playbook-lambda.md)).
- **Scope:** 4 accounts in plain Terraform ([ADR-0003](docs/adr/0003-accounts-and-terraform.md)), one Region ([ADR-0004](docs/adr/0004-single-region.md)), detection services chosen for cost ([ADR-0005](docs/adr/0005-detection-services-scope.md)).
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
Expected output, excerpt from [`docs/evidence/verify-fast-2026-12-06.txt`](docs/evidence/verify-fast-2026-12-06.txt):
```
All checks passed!
160 passed, 68 skipped in 23.53s
terraform scan results:
Passed checks: 111, Failed checks: 0, Skipped checks: 16
INF no leaks found
exit=0
```
The 68 skipped tests are the `TestEventPattern` checks, which need the AWS Emulator or an account. Then, to see a rule fire on real attack data:
```bash
.venv/bin/python -m pytest -q tests/test_replay.py   # Windows: .venv/Scripts/python
```
And the false-positive scan (about 10 minutes, low memory); excerpt from [`docs/evidence/flaws-fp-budget.json`](docs/evidence/flaws-fp-budget.json):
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

## Results
Measured offline on 2026-12-05 and 2026-12-06. Each number links to its evidence. Phase 2 numbers (coverage, detection time, remediation time, real cost) are **TBD (not measured)**.

| Result | Number | Data | Evidence |
|---|---|---|---|
| Test suite | 160 passed, 68 skipped, checkov 111 passed / 0 failed | moto (simulated AWS) | [verify-fast output](docs/evidence/verify-fast-2026-12-06.txt) |
| Rules and fixtures | 16 rules, 68 fixtures (36 positive, 32 negative), all as expected | **synthetic** events written for each rule | [`detections/`](detections), [`tests/test_detections.py`](tests/test_detections.py) |
| Labeled attack replay | 14 of 14 labeled checks pass on 13 recorded CloudTrail events, 8 rules | **simulated** attacks recorded by Splunk ([attack_data](https://github.com/splunk/attack_data), Apache-2.0) | [manifest](tests/replay/splunk/manifest.yml), [`tests/test_replay.py`](tests/test_replay.py) |
| False-positive budget | 171 alerts in 1,939,207 events: 122 attack activity, 49 expected admin noise, **0 false positives** after 1 rule fix | real CloudTrail from flaws.cloud, a public attack-training site | [`flaws-fp-budget.json`](docs/evidence/flaws-fp-budget.json), [labels](docs/06-results.md#false-positive-budget-on-real-world-noise-flawscloud) |
| Bugs caught before deploy | e.g. a read-only rule that could never fire, alerts blocked by a KMS condition, a role usable by any Lambda | replay and Codex reviews | [`docs/06-results.md`](docs/06-results.md), [Codex round 3](docs/evidence/codex-review-2026-12-05-round3.txt) |

Full results and labels: [`docs/06-results.md`](docs/06-results.md). Retrospective: [`docs/07-retro.md`](docs/07-retro.md).

## Next steps
1. Deploy once to a sandbox account and tear down the same day ([`docs/runbook-deploy.md`](docs/runbook-deploy.md)); measure detection and remediation time.
2. Run the 10-item Stratus Red Team attack set and report coverage (target ≥ 9 of 10).
3. Detect the other ways to switch the playbook off ([#4](https://github.com/inyunch/sentinelops/issues/4)); key and EC2 containment playbooks (phase 2).

Current state and open decisions: [`docs/STATUS.md`](docs/STATUS.md).
