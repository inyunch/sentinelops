# SentinelOps — project brief

Input for brainstorming. The spec (docs/02-requirements.md) is written from this brief and the owner's answers; this file is not the spec.

**Business problem:** Misconfigurations and leaked credentials are common breach entry points, and small teams cannot triage every alert.

**Success metric:** Mean time to detect and to remediate, share of findings auto-remediated, and detection coverage of simulated attacks.

**Cloud:** AWS

Scope:
- Terraform: AWS Organizations with management, security, and sandbox accounts; SCPs (deny root use, deny leaving the org, region restrictions); centralized CloudTrail; GuardDuty, Security Hub, and Config delegated to the security account.
- Response: EventBridge -> Lambda playbooks: block public S3, deactivate an exposed access key, isolate an EC2 instance with a quarantine security group. Each playbook has a test that simulates the event.
- Triage assistant: Amazon Bedrock with Guardrails summarizes a finding and proposes next steps; posts to Slack or SNS. The model never takes actions itself.
- Detection-as-code: rules in Git, CI runs checkov or OPA on IaC and unit tests on playbooks.
- Map each control to NIST CSF 2.0 Detect and Respond functions in the README.
- Run the AWS Well-Architected Security MCP server against the sandbox account before and after the baseline, and record the difference in docs/06-results.md.

Keep monthly cost under the budget alert; tell me which services bill continuously.
