# SentinelOps — Threat model (POC + phase 2)

## Assets
Workload data in S3; IAM credentials; CloudTrail logs; evidence objects; the playbooks' own IAM roles; the detections repo.

## Trust boundaries
1. Internet → AWS APIs. 2. Sandbox account → Security Tooling / Log Archive (cross-account). 3. GitHub Actions → AWS (OIDC). 4. Bedrock triage → humans (recommend only).

## Threats → controls (NIST CSF 2.0)
| Threat | Control | CSF function |
|---|---|---|
| Bucket made public | Rule `s3-block-public-access-removed` + S3 playbook | Detect DE.CM, Respond RS.MI |
| Logging turned off to hide activity | Rule `cloudtrail-logging-stopped`, which also matches the SCP-denied attempt; SCP denies StopLogging (phase 2) | Protect PR.PS, Detect DE.CM |
| Leaked access key | Rule `iam-key-quarantine-attached`; key playbook contains, then asks | Detect DE.AE, Respond RS.MI |
| Snapshot exfiltration | Rule `ebs-snapshot-shared-externally` (alert only) | Detect DE.CM |
| Snapshot made public | Rule `ebs-snapshot-made-public` (critical, alert only) | Detect DE.CM |
| Bucket policy, ACL or access point backdoor | Rule `s3-bucket-policy-changed` (Block Public Access does not cover a single external account) | Detect DE.CM |
| Admin user created for persistence | Rule `iam-admin-policy-attached` | Detect DE.CM |
| Windows password data harvested | Rule `ec2-password-data-requested` | Detect DE.CM |
| Stolen instance credentials | Rule `ec2-instance-credentials-exfiltrated` (GuardDuty) + EC2 isolation, contain then approve | Detect DE.AE, Respond RS.MI |
| Discovery from an instance | Not detected in v1 (needs a threshold rule); documented gap in `detections/coverage.yml` | Detect (gap) |
| Backdoor role trust or new role | Rule `iam-backdoor-role-trust`, UpdateAssumeRolePolicy and CreateRole (excludes exactly the Terraform CI role) | Detect DE.CM |
| Playbook breaks a legit public site | Allowlist needs tag `sentinelops:allow-public=true` AND the Terraform list; DRY_RUN default | Govern GV.RM |
| Attacker deletes evidence | Evidence in Log Archive, CMK, Object Lock in governance mode with short retention (phase 2) | Recover RC.RP, Protect PR.DS |
| Over-privileged playbook role | Least-privilege role per playbook; IAM Access Analyzer (phase 2; cannot be tested on the emulator) | Protect PR.AA |
| Playbook or detections switched off in the account (throttle or delete the Lambda, remove its invoke permission, disable or retarget a rule, disable or delete a CMK) | Rules `lambda-playbook-modified`, `eventbridge-detection-rule-tampered`, `kms-key-disabled-or-policy-changed` (outside `terraform-ci`; issue #4); SCP denies these calls to everyone but `terraform-ci` (phase 2) | Detect DE.CM, Protect PR.PS |
| Malicious rule change lets attacks through | PR review, fixtures required, CI gate | Govern GV.SC, Identify ID.IM |
| Leaked CI credentials | OIDC scoped to repo and ref; no long-lived keys | Protect PR.AA |

## POC residual risks
- Authorization is untested (ADR-0002).
- The offline matcher is a subset: the allowlisted operators are tested, and anything else raises.
- AWS Emulator caveats: emulated code runs with the user's own permissions; bind to 127.0.0.1 only; keep auth on; unset real AWS credentials; test data only; telemetry off.
