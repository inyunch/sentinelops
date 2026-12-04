# SentinelOps Spec Research: AWS Security Baseline, Costs, Playbooks, Attack Simulation, Detection-as-Code (Dec 2026)

> Research run on 2026-12-04 with an AI research tool. Inline source links were not carried over.

Build SentinelOps as a four-account AWS Organization (management, Security Tooling, Log Archive, sandbox) using pure Terraform rather than Control Tower. Delegate GuardDuty, Security Hub CSPM, Config, the organization trail and root access management to Security Tooling. Limit it to one Region. At that size an idle sandbox should cost roughly $5–20 a month, so set a $30 cap. The rest of this report covers what actually drives that cost, which playbooks to build first and what makes them risky, how to test detections safely, and how to structure the rules repo.

## TL;DR
- **Structure:** Follow the AWS SRA pattern: a Security OU holding two separate accounts, Security Tooling and Log Archive. Use pure Terraform and Organizations, and turn on centralized root access management (free). Add a Log Archive account to your three-account plan; it costs nothing and is the main separation the SRA cares about.
- **Cost:** The levers are GuardDuty protection plans, which Security Hub you pick (CSPM per-check vs. the new per-resource Essentials plan), the Config recording scope, and avoiding a second CloudTrail copy. Suspend GuardDuty between demos (findings kept). Never disable it (findings deleted). Stop the Config recorder (history kept).
- **Scope:** Your three playbooks match what AWS ships first. Make them safe with allowlists, evidence capture, a dry-run mode, and two-step EC2 isolation. Test with GuardDuty sample findings, then Stratus Red Team. Never push a real key to GitHub, and never run DoS tests. Write rules as Sigma-style YAML with positive and negative fixtures, tested in CI with EventBridge `TestEventPattern`.

## 1. Account structure and baseline controls

**What AWS recommends.** The SRA puts the Org Management account at the top. Below it are a Security OU with "two specific accounts: one for Security Tooling and the other for Log Archive", plus Infrastructure OUs (Network, Shared Services) and Workloads OUs. The SRA checklist includes the following:
- Security Tooling is the delegated administrator for the organization trail, Security Hub CSPM, Config, GuardDuty, IAM Access Analyzer and centralized root access management.
- Security Hub CSPM findings are aggregated in Security Tooling.
- The Log Archive bucket uses S3 Object Lock and versioning.
- GuardDuty findings are exported to Log Archive.

**Root access management.** Centralized root access lets you delete member-account root credentials and do privileged tasks with short-lived `sts:AssumeRoot` sessions. AWS says it is "available at no additional cost."

**RCPs.** Resource control policies (launched November 13, 2024) set the maximum permissions on resources. At launch they covered S3, STS, KMS, SQS and Secrets Manager; AWS added Cognito and CloudWatch Logs on January 22, 2026 (AWS What's New). The standard identity-perimeter RCP denies principals outside your organization (`aws:PrincipalOrgID`) and exempts AWS services (`aws:PrincipalIsAWSService`).

**Control Tower.** There is "no additional charge" for Control Tower, but you pay for what it enables. In landing zones 3.x it creates Log Archive and Audit accounts and turns on continuous Config recording of all resources in every enrolled account in each governed Region. AWS warns that ephemeral workloads may raise Config costs. Landing zone 4.0 makes the Config integration optional and per-OU.

**What this means for the spec.**
- Use 4 accounts: mgmt, security-tooling, log-archive, sandbox.
- Skip the Infrastructure OUs and Control Tower. Record "would use Control Tower or LZA in production" as an ADR. Terraform shows more skill and keeps Config costs under your control.
- SCP baseline:
  - deny leaving the organization;
  - deny stopping or deleting CloudTrail, GuardDuty, Config and Security Hub;
  - deny use of the root user;
  - deny all non-approved Regions;
  - deny disabling S3 Block Public Access.
- Add one identity-perimeter RCP on S3, STS and KMS.
- Acceptance criteria:
  - no member account has root credentials;
  - the log bucket has Object Lock;
  - an SCP-denied `StopLogging` call fails, and the denial is logged.

## 2. Monthly cost (idle sandbox, 4 accounts, 1 Region)

| Service | Price driver (official pricing, Nov 2026) | Sandbox setting | Expected |
|---|---|---|---|
| CloudTrail | First copy of management events free; extra copies $2.00/100k; data events $0.10/100k; Lake $0.75/GB ingest | One org trail to S3, no data events, no Lake, no CloudWatch Logs | ~$0 plus S3, and $1.00/month for one KMS customer managed key (plus $0.03 per 10,000 requests beyond 20,000 free a month) |
| GuardDuty | Foundational $4.00 per 1M CloudTrail events (can't be disabled); S3 Protection $0.80/1M; Runtime $1.50/vCPU; EBS malware $0.03/GB; RDS $1/vCPU | Foundational only; S3 Protection on; Runtime, EKS, RDS and Malware off | A few dollars in total |
| Security Hub CSPM | $0.0010 per check; first 10k ingestion events free; 30-day trial | FSBP standard only, one Region | Cents to a few dollars |
| New Security Hub (Essentials) | $3.75 per resource unit (EC2 = 1, Lambda = 1/12, IAM principal = 1/125); 30-day trial | Optional; trial for the demo only | ~$4–8 |
| Config | $0.003 per continuous configuration item (CI); $0.012 per daily CI; $0.001 per rule evaluation | Continuous recording of selected types; global IAM types in the home Region only | $1–5, rising with Terraform churn |

GuardDuty includes Extended Threat Detection, which correlates attack sequences, at no extra charge. The GuardDuty trial is 30 days per account per Region.

**Recent changes.** The new Security Hub became generally available on December 2, 2025 (AWS What's New), and the old product was renamed Security Hub CSPM. Essentials bundles CSPM, Inspector EC2 scanning and a **service-linked Config recorder**. That recorder cannot be stopped, only deleted.

**What drives cost up.**
- Recording every resource type continuously while running `terraform apply`/`destroy` in a loop.
- A second management-event trail. Control Tower and member-account trails are common culprits.
- Data events on busy buckets.
- GuardDuty Runtime Monitoring and Malware plans.
- Enabling every security standard.

**Turning services off between demos.**
- **GuardDuty:** suspend it. That stops analysis and billing, and existing findings stay intact. Findings are kept for 90 days. *Disabling* GuardDuty deletes findings and configuration permanently. S3 Malware Protection keeps billing even after you suspend.
- **Security Hub CSPM:** disabling it deletes archived findings after 30 days and active findings and settings after 90 days.
- **Config:** stopping the recorder keeps the history (7 years by default), and no new CIs are billed. Active rules can still run.
- **Re-enabling:** you lose the detection gap while services were off. Don't count on the trial resetting; AWS doesn't document that.

**Implication.** Set a $30/month cap with AWS Budgets alerts at 50%, 80% and 100%. Export findings to Log Archive through EventBridge so history outlives the 90-day limit. Prefer suspending to disabling.

## 3. Automated remediation: what to build first and what goes wrong

**What AWS ships first.** Automated Security Response on AWS (ASR) runs Security Hub-triggered playbooks as SSM Automation documents. Its early remediations cover:
- public S3 (`ASR-ConfigureS3PublicAccessBlock`, `ASR-ConfigureS3BucketPublicAccessBlock`);
- unused access keys;
- open security groups;
- password policy;
- VPC flow logs;
- public RDS snapshots and Lambda functions.

Config remediation also runs through SSM Automation. Your three playbooks line up with ASR and AWS's containment guidance.

**Known risks.**
- **Breaking production.** AWS's own guidance warns that turning off public S3 access "could create an outage" if the bucket serves a website. Mitigate with an approved-public tag or allowlist.
- **EC2 isolation doesn't cut existing sessions.** Changing security groups does not interrupt *tracked* connections. AWS's re:Invent SEC327 method is two steps. First attach a group allowing 0.0.0.0/0, which makes connections untracked. Then switch to an empty isolation group. Use a NACL as a fallback.
- **Key deactivation side effects.** Deactivating a key breaks whatever uses it. AWS's own quarantine attaches a deny policy (AWSCompromisedKeyQuarantineV3) instead of disabling the key, to limit disruption. Copy that approach: attach a deny policy and tag the key, and only deactivate it after a human approves.
- **Evidence destruction.** Snapshot EBS volumes and capture instance metadata before isolating. Never terminate the instance.
- **Over-permissive roles.** Give each playbook its own Lambda role scoped to the single API it needs.
- **Remediation loops and drift.** Terraform can re-apply the very setting a playbook just fixed, so make playbooks idempotent.

**Acceptance criteria.** Each playbook should have:
- a `DRY_RUN` flag;
- an allowlist check;
- an evidence step, with output to Log Archive;
- idempotency;
- a rollback runbook;
- a measured time to remediate (MTTR).

Only S3 Block Public Access is fully automatic. Key and EC2 actions contain the threat and then wait for a human. The Bedrock triage assistant only recommends.

## 4. Safe attack simulation

**Tools, in order of cost and realism.**
1. **`CreateSampleFindings`** (free). Generates one sample of each finding type, including attack-sequence types, or chosen types via the API. AWS says samples "may look different from real findings" but are meant for testing EventBridge rules and filters. Treat these as plumbing tests, not detection tests.
2. **GuardDuty Tester** (CDK, 105+ scenarios). Creates real EC2, EKS and ECS resources. AWS recommends running it "in a dedicated and isolated AWS account". Run it rarely and tear it down the same day.
3. **Stratus Red Team.** Each technique has warmup, detonate, revert and cleanup steps, with prerequisites built by Terraform. Examples include `aws.defense-evasion.cloudtrail-stop`, `aws.exfiltration.ec2-share-ebs-snapshot` and `aws.persistence.iam-backdoor-role`. It is the best fit for "detection coverage of simulated attacks", and Atomic Red Team's cloud tests wrap it. Always use `--cleanup`.
4. Pacu and CloudGoat are larger offensive toolkits and labs. They are optional and out of scope for v1.

**Never do these.**
- DoS or simulated DoS. AWS prohibits it "against ANY AWS asset, yours or otherwise".
- Port, protocol or request flooding, DNS zone walking, or bucket and subdomain takeover.
- C2 or red-team, phishing or malware simulations without the AWS Simulated Events form.
- Pushing a real key to public GitHub. In Unit 42's December 2025 test, a key pushed at 18:50:05 UTC had AWSCompromisedKeyQuarantineV3 attached at 18:50:15. Unit 42's EleKtra-Leak research found attackers used exposed keys "within five minutes of their initial exposure on GitHub." To test the leaked-key path, write a detection on `AttachUserPolicy` where `policyArn` contains `AWSCompromisedKeyQuarantine`, and test it with a synthetic CloudTrail fixture.

**Acceptance criteria.** A scripted run of N Stratus techniques. Report the share detected, the time to detect (MTTD) per technique, and confirm `stratus status` shows everything cleaned up.

## 5. Detection-as-code

**How mature teams do it.**
- **Sigma:** YAML with `title`, a unique `id`, `status` (experimental/test/stable), `logsource: {product: aws, service: cloudtrail}`, `detection`/`condition`, `falsepositives`, `level`, and `tags: attack.tXXXX` for ATT&CK mapping.
- **Panther:** a paired `.py` and `.yml` per rule, with a `Tests:` block that must include positive *and* negative cases. CI runs `panther_analysis_tool test`.
- **Elastic detection-rules:** TOML rules with schema validation, pytest unit tests, and versions tracked by content hash in `version.lock.json`.

**Applied to SentinelOps.**
- **Repo layout.** One folder per rule containing:
  - `rule.yml`, with Sigma-style metadata, ATT&CK tags, NIST CSF 2.0 ID, severity, SemVer version and owner;
  - `pattern.json`, the EventBridge pattern;
  - `tests/positive/*.json` and `tests/negative/*.json`, which are redacted real CloudTrail events.
- **CI steps:**
  - lint YAML and JSON;
  - validate against a schema, with required fields and an ATT&CK tag format;
  - require at least one positive and one negative fixture;
  - run each fixture through `aws events test-event-pattern`, using GitHub OIDC into the sandbox;
  - bump the version when the pattern hash changes;
  - `terraform plan` on the PR, `apply` on merge.
- **Nightly or on-demand integration test.** Detonate a Stratus technique, then assert that the alert arrives within X minutes, like Datadog's Threatest.
- **Limitation to document.** EventBridge patterns match single events with exact ARN matching. Threshold or sequence rules need Athena or CloudWatch scheduled queries, or GuardDuty Extended Threat Detection.

## Caveats
- Several cost figures come from secondary 2026 blogs that quote AWS pricing pages. Check them against the AWS Pricing Calculator for your Region.
- The $5–20 estimate is a projection, not a measurement. Treat the first month's bill as the real baseline.
- Running one Region and denying the others breaks with the SRA's guidance to enable GuardDuty everywhere. Document it as a cost trade-off made deliberately.

## Decisions to make before writing the spec
1. Three or four accounts. Recommended: four, with a separate Log Archive.
2. Control Tower or pure Terraform. Recommended: Terraform, plus an ADR.
3. Security Hub CSPM (cheap, ASFF) or the new Security Hub Essentials (OCSF, $3.75 per unit, Config recorder that can't be stopped). Recommended: CSPM, with an Essentials trial for the demo.
4. Home Region and the Region-deny list.
5. GuardDuty plans: foundational plus S3 only?
6. Config recording: which resource types, and continuous or daily?
7. The cap ($30 suggested) and the suspend/stop runbook between demos.
8. For each playbook, whether it is fully automatic or contains and then asks for approval, and what counts as an allowlisted exception.
9. Rule format: Sigma-style YAML plus EventBridge JSON, or Sigma with a custom converter.
10. The attack set and target numbers: which Stratus techniques define coverage, and MTTD/MTTR targets such as under 15 minutes to detect and under 5 minutes to remediate S3.
