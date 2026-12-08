# Resume bullets and talking points (SentinelOps)

Every number below is from [`06-results.md`](06-results.md), measured offline from 2026-12-05 to 2026-12-07. Each one is labeled with the kind of data behind it. Nothing has been deployed to AWS yet, so detection time, remediation time and cost are **not** claimed. Update after the sandbox run ([`runbook-deploy.md`](runbook-deploy.md)).

## Bullets
- **Built a detection-as-code pipeline for AWS**: 18 EventBridge rules (written in Terraform, not yet deployed) with MITRE ATT&CK and NIST CSF 2.0 metadata, each gated in CI by positive and negative test events (88, synthetic). Validated it on 1.94M real CloudTrail events from a public attack-training site: **171 alerts, 0 false positives** after one rule fix.
- **Replayed recorded attack data through the rules**: 18 CloudTrail events from Splunk's attack simulations (simulated attacks, Apache-2.0), **19 of 19 labeled checks pass**. The replay exposed a deployment bug that unit tests had missed: a rule on a read-only API call that EventBridge would never have delivered. Fixed before any deploy.
- **Designed a least-privilege auto-remediation Lambda for S3 public access**:
  - dry-run by default
  - two-key allowlist
  - evidence written before any change
  - idempotent retries
  - an IAM role kept identical to the code's API calls by a test

  Terraform passes **checkov with 0 failed checks** and **197 automated tests** (plus 88 `TestEventPattern` checks that need AWS, not yet run). Two P1 IAM/KMS findings from an adversarial AI code review were fixed test-first.

Shorter variant: *Built and validated AWS detection-as-code (18 rules): 0 false positives on 1.94M real CloudTrail events, 19/19 on recorded attack simulations, plus a least-privilege auto-remediation Lambda (checkov 0 failed).*

## Talking points
**1. Design trade-off: what to fix automatically ([ADR-0006](adr/0006-response-automation-levels.md)).**
- **The call:** only one response is fully automatic, re-enabling S3 Block Public Access.
- **Why that one:** it closes the exposure and cannot take anything down. The worst case is that a bucket meant to be public stops serving publicly. That's why the allowlist needs both a tag *and* a Terraform-managed list: a tag alone can be set by whoever made the bucket public.
- **What waits for a human (designed for phase 2, not built yet; only the S3 playbook exists):** leaked keys and compromised instances would be contained automatically (deny policy, snapshot, isolation). Anything destructive waits for approval, because deleting a key or stopping an instance can cause an outage.
- **The cost of that choice:** slower time to remediate for those cases. In exchange, the pipeline is designed so it cannot cause an outage.

**2. A bug the tests caught before deploy: a rule that could never fire.**
- **The bug:** `ec2-password-data-requested` matched `GetPasswordData` correctly in unit tests. Replaying a recorded attack event showed the call is *read-only*.
- **Why it mattered:** EventBridge delivers read-only CloudTrail events only to rules in state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`, and the Terraform had set every rule to `ENABLED`. The rule would have looked healthy and never alerted.
- **The fix:** a `readonly_events` field in the rule metadata drives the Terraform state. A test now fails if a read-only attack sample's rule lacks it.
- **The lesson:** test the deployment path, not just the pattern.

An alternative for point 2: an adversarial review found that the alert topic's KMS key policy used an `aws:SourceAccount` condition. That condition is unsupported for EventBridge publishing to encrypted SNS, so every alert would have failed silently. [ADR-0007](adr/0007-kms-key-policy-wildcards.md) records it.
