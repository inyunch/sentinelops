# SentinelOps — datasets and open-source tools (researched 2026-12-05)

## Datasets (replay real CloudTrail through the rules with no AWS account)
| Use | Dataset | Licence | Notes |
|---|---|---|---|
| **Real-world noise / false-positive test** | flaws.cloud CloudTrail logs, released by Scott Piper (Summit Route), ~1.94M events 2017–2020, 20 gzipped JSON chunks: https://summitroute.com/downloads/flaws_cloudtrail_logs.tar | Public release; no formal licence stated, so download script only | Run every rule over it, count matches per rule: a quick false-positive budget without any AWS spend. |
| **Labeled attack CloudTrail** | Splunk `attack_data` (github.com/splunk/attack_data): e.g. T1530 public S3 bucket, T1562.008 CloudTrail changes, T1537 AMI/snapshot sharing, T1110.003 console brute force | Apache-2.0 | Use as extra positive fixtures (subset copied with attribution, or fetched in CI via git-lfs). |
| Simulated attacks (phase 2, needs sandbox) | Stratus Red Team | Apache-2.0 | Already in the plan. |

## Open-source tools
| Tool | Licence | Role |
|---|---|---|
| Sigma rules + pySigma | DRL-1.1 (rules) / LGPL-2.1 (pySigma) | Rule metadata conventions; cross-check our rules |
| Prowler | Apache-2.0 | CIS/FSBP posture checks before/after baseline (needs account) |
| Cloud Custodian | Apache-2.0 | Alternative policy-as-code remediation to compare in an ADR |
| checkov / tflint / conftest | Apache-2.0 / MPL / Apache-2.0 | IaC gates (already in Makefile) |
| CloudGoat / flaws2.cloud | BSD-3 / public | Vulnerable-by-design labs (sandbox only) |
