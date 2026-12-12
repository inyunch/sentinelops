# SentinelOps — PR/FAQ

Status: draft, 2026-12-04. Inputs: `docs/00-brief.md`, `docs/research/01-domain.md`.
All numbers below are **targets or projections**, not measurements. Measured values go in `docs/06-results.md`.

> **Built vs. designed (2026-12-07).** The press release describes the finished product. Built and tested offline so far: 18 detection rules with fixtures, the S3 Block Public Access playbook (with `DRY_RUN` and the two-key allowlist), and Terraform for the sandbox account (alerts, budget, rules, playbook; not yet deployed). Everything else is listed under [Next steps](#next-steps-phase-2-not-built-yet).

---

## Press release

**SentinelOps catches leaked keys and open buckets in a small AWS organization, and contains them within minutes**

*A security baseline, three response playbooks and an AI triage note per finding, all in Terraform, for teams without a security operations center.*

**The customer.** A platform or DevOps team of 2–10 engineers running one AWS organization. Nobody on the team is a full-time security analyst. GuardDuty or Security Hub may already be turned on, but findings pile up unread.

**The problem.** Misconfigurations and leaked credentials are common ways into cloud accounts. Attackers have used keys exposed on GitHub within five minutes (Unit 42, EleKtra-Leak research, cited in `docs/research/01-domain.md`). A small team cannot read every alert, and a public bucket or a stolen key can sit unnoticed for days.

**The solution.** SentinelOps is a Terraform baseline for a four-account AWS organization: management, Security Tooling, Log Archive and sandbox. Guardrails (SCPs and an RCP) prevent the worst mistakes. An organization-wide CloudTrail, GuardDuty, Security Hub CSPM and Config detect the rest, managed from the Security Tooling account. When a finding arrives, EventBridge runs a playbook:

- **Public S3 bucket:** Block Public Access is turned on automatically, unless the bucket is on the allowlist.
- **Exposed access key:** a deny policy is attached and the key is tagged; the key is deactivated only after a human approves.
- **Compromised EC2 instance:** a snapshot is taken first, then the instance is isolated in two steps; anything further waits for approval.

Each finding also gets a short triage note from Amazon Bedrock (with Guardrails), posted to Slack or SNS: what happened, what was already contained, and the suggested next step. The model only advises. It never calls AWS.

Detections live in Git as rules with test fixtures. CI rejects a rule that has no positive and negative test, and rejects infrastructure code that fails policy checks (checkov in CI; conftest policies on the plan run locally in `make verify` since 2026-12-11, and in CI in phase 2).

**Quote (hypothetical customer).** "We had GuardDuty on for a year and nobody read it. Now a public bucket is closed before anyone on the team has seen the alert, and the key and instance cases arrive already contained, with a note telling us what to check."

**Targets (to be measured).** In a scripted run of 10 simulated attacks:
- at least 9 detected;
- time to detect under 15 minutes;
- time to remediate or contain under 5 minutes after detection;
- an idle monthly cost under the $30 budget.

**How to start.** Clone the repo and run `make verify`. Then run `terraform plan` on `infra/envs/sandbox`; the account owner runs `apply`. Run `make simulate` (planned) to detonate the attack set and print coverage and timing.

---

## External FAQ (customers)

**Will it break my running applications?**
Only the S3 playbook acts on its own, and it skips allowlisted buckets. A bucket is exempt only if it has the tag `sentinelops:allow-public=true` **and** is listed in Terraform, so nobody can exempt a bucket with a tag alone. The key and EC2 playbooks contain first and then wait: a deny policy is easy to remove, and isolation is reversible. Every playbook has a `DRY_RUN` mode and a rollback runbook (built so far: the S3 playbook's `DRY_RUN`; rollback runbooks are phase 2).

**Does the AI touch my account?**
No. Bedrock receives the finding and returns text. Its role has no permissions except invoking the model. Guardrails filter its input and output.

**What does it cost?**
The research projects $5–20 a month for an idle sandbox. That is a projection, not a measurement (see the internal FAQ). A budget with alerts at 50%, 80% and 100% of $30 is part of the Terraform.

**Which attacks does it catch?**
The coverage set is 8 Stratus Red Team techniques plus 2 synthetic events (defined in `detections/coverage.yml`):

| # | Technique | Exercises |
|---|---|---|
| 1 | Scripted `DeleteBucketPublicAccessBlock` on a test bucket | S3 playbook |
| 2 | `aws.credential-access.ec2-steal-instance-credentials` | EC2 isolation playbook |
| 3 | Synthetic CloudTrail event: AWS attaches `AWSCompromisedKeyQuarantine*` | key playbook |
| 4 | `aws.defense-evasion.cloudtrail-stop` (blocked by the SCP; the denied attempt is detected) | detection |
| 5 | `aws.persistence.iam-create-admin-user` | detection |
| 6 | `aws.persistence.iam-backdoor-role` | detection |
| 7 | `aws.exfiltration.ec2-share-ebs-snapshot` | detection |
| 8 | `aws.credential-access.ec2-get-password-data` | detection |
| 9 | `aws.discovery.ec2-enumerate-from-instance` | expected gap: needs a threshold rule (out of scope for v1) |
| 10 | `aws.exfiltration.s3-backdoor-bucket-policy` (grants one external account, which Block Public Access does not treat as public) | detection |

**Can I add my own detections?**
Yes. Add a folder with `rule.yml` (Sigma-style metadata, ATT&CK tag, NIST CSF 2.0 ID), `pattern.json` (an EventBridge pattern), and positive and negative CloudTrail fixtures. CI tests the pattern against the fixtures.

**What can't it detect?**
EventBridge rules match one event at a time. Threshold and sequence rules ("10 failed logins in 5 minutes") are left to GuardDuty Extended Threat Detection, or to a later phase with Athena.

---

## Internal FAQ

**Why now?**
Leaked keys are exploited within minutes, faster than a small team can triage. AWS now provides the parts (root access management, RCPs, GuardDuty Extended Threat Detection), but a small team still has to put them together, write the response and test it. SentinelOps does that, with tests.

**What does it cost, and which services bill continuously?**
These figures come from AWS pricing as quoted in `docs/research/01-domain.md` (Nov 2026; some via secondary sources). They are not yet checked with the AWS Pricing MCP server; that happens in `docs/03-cost-model.md`. Assumptions: 4 accounts, 1 Region, idle sandbox.

| Service | Bills continuously? | Driver | Idle projection |
|---|---|---|---|
| GuardDuty (foundational + S3 Protection) | **Yes**, while enabled | $4.00 per 1M CloudTrail events; S3 $0.80 per 1M | a few $ |
| AWS Config | **Yes**, while the recorder runs | $0.003 per configuration item; $0.001 per rule evaluation | $1–5, more during Terraform churn |
| Security Hub CSPM | **Yes**, periodic checks | $0.0010 per check | cents to a few $ |
| KMS customer managed keys | **Yes**, flat | $1.00 per key per month | $1 per key |
| CloudTrail org trail + S3 Log Archive | **Yes**, storage grows | first management copy free; S3 storage | ~$0–1 |
| EventBridge, Lambda | No, per event | invocations | ~$0 |
| Bedrock | No, per token | one call per finding | ~$0 idle |
| AWS Budgets | No | first two budgets free | $0 |

Between demos: **suspend** GuardDuty (findings kept) and **stop** the Config recorder (history kept). Never *disable* GuardDuty, which deletes findings. This runbook lands with the requirements.

**What are the risks?**
- A playbook breaks a running app. Mitigation: the allowlist, contain-then-approve, and `DRY_RUN`.
- EC2 isolation leaves existing connections open. Mitigation: AWS's two-step method (untracked group first, then the empty group), with a NACL as fallback.
- Evidence is lost. Mitigation: snapshot before isolating, never terminate.
- Terraform and a playbook keep undoing each other. Mitigation: idempotent playbooks, with Terraform holding the same secure setting.
- Object Lock prevents teardown. Mitigation: governance mode with a short retention period in the sandbox (the exact value is set in the requirements).
- The cost estimate is wrong. Mitigation: the $30 budget alert, with the first real bill treated as the baseline.

**What will we not build?**
- Control Tower or Landing Zone Accelerator. Recorded in an ADR as "what production would use".
- Infrastructure and Workloads OUs beyond the sandbox.
- More than one Region. This departs from SRA guidance; recorded in an ADR as a cost decision.
- The new Security Hub (Essentials): its Config recorder cannot be stopped, which works against the cost cap.
- GuardDuty Runtime, EKS, RDS and Malware Protection.
- Pacu, CloudGoat, DoS testing of any kind, and pushing a real key anywhere.
- AI that takes actions.
- Threshold or sequence detections in v1.

---

## Decisions carried into the requirements (2026-12-04)

Decision 8 was chosen by the owner. The others were the AI assistant's calls, made after the owner said "do any decision you pick"; the owner can override any of them.

| # | Decision | Choice | Why |
|---|---|---|---|
| 1 | Accounts | 4: management, Security Tooling, Log Archive, sandbox | SRA separation; the extra account costs nothing |
| 2 | Control Tower or Terraform | Pure Terraform + Organizations, plus an ADR | Keeps Config scope (and cost) under our control; shows the work |
| 3 | Security Hub | CSPM with the FSBP standard only; no Essentials | Per-check pricing; its Config recorder can be stopped |
| 4 | Home Region | `us-east-1`; SCP denies other Regions, with exemptions for global services | Widest Bedrock model and Guardrails availability; global services live there |
| 5 | GuardDuty plans | Foundational + S3 Protection only | All 9 coverage items rely on CloudTrail or S3 signals |
| 6 | Config recording | Continuous, selected types only: S3 buckets, EC2 instances and security groups, IAM users, roles and policies (IAM in the home Region only) | The resources the playbooks and rules act on; keeps Terraform churn cheap |
| 7 | Cost cap | $30 a month; alerts at 50/80/100%; suspend/stop runbook | Research projection $5–20 idle, plus headroom for simulation days |
| 8 | Playbook automation | S3 automatic, with an allowlist; key and EC2 contain-then-approve | **The owner's choice.** Contain fast without risking outages |
| 9 | Rule format | Sigma-style `rule.yml` + EventBridge `pattern.json`, no converter | Testable directly with `test-event-pattern`; no converter to maintain |
| 10 | Attack set and targets | The 10 items above; ≥9/10 detected, time to detect < 15 min, time to remediate or contain < 5 min after detection | Covers all three playbooks and the main persistence and exfiltration paths. **Corrected 2026-12-05:** the first draft had 9 items and used the bucket-policy backdoor to exercise the S3 playbook, which it cannot do; the owner to confirm |

---

## Next steps (Phase 2, not built yet)
As of 2026-12-11, none of these exist in the repo:
- The 4-account organization (management, Security Tooling, Log Archive), SCPs and the RCP.
- GuardDuty, Security Hub CSPM and Config. (The CloudTrail trail, [#5](https://github.com/inyunch/sentinelops/issues/5), is built and was deployed once.)
- The key and EC2 containment playbooks, and rollback runbooks for every playbook.
- Bedrock triage notes with Guardrails, and Slack delivery.
- `make simulate`, conftest policies in CI, and the suspend/stop runbook for GuardDuty and Config.
