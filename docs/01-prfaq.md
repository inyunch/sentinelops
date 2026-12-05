# SentinelOps — PR/FAQ (draft, POC phase)

## Press release
**SentinelOps cuts the time a small cloud team needs to catch and fix the most common AWS breach entry points.**

Teams of 2–10 engineers run real workloads on AWS but cannot staff a SOC. A bucket goes public or a key leaks to GitHub, and nobody looks at the alert for days. SentinelOps is a Terraform-built security baseline (four accounts, organization CloudTrail, GuardDuty, Security Hub CSPM, Config). It adds detection rules kept in Git and tested like code, plus response playbooks that are safe by default: they dry-run first, honor an allowlist, capture evidence before acting, and are idempotent.

> "We don't need more alerts. We need the three that matter fixed before anyone has to wake up." — persona: platform lead at a 30-person startup (illustrative quote).

How to start: clone the repo, run `make test` (no AWS account needed), then point the same tests at the AWS Emulator or a sandbox account.

## External FAQ
- **Does it change my resources automatically?** Only S3 Block Public Access, and only with `DRY_RUN=false`. Key and EC2 playbooks contain the threat, then wait for a human.
- **What if my bucket is meant to be public?** Tag it `sentinelops:approved-public=true`. The playbook records evidence and skips it.
- **How do I know a rule works?** Every rule ships positive and negative fixtures, and CI fails if either side is missing.

## Internal FAQ
- **Cost?** Idle sandbox is estimated at $5–20/month, capped at $30 (see 03-cost-model.md). This is a projection, not a measurement.
- **Why now?** Leaked keys are used within minutes of exposure (Unit 42, EleKtra-Leak research; see docs/research/01-domain.md).
- **Risks?** Auto-remediation can cause an outage, mitigated by the allowlist and dry-run default. The emulator cannot test IAM or policy denials (see ADR-0002).
- **What we will not build:** a SIEM, multi-Region coverage, or an AI that takes actions (the Bedrock triage assistant only recommends).
