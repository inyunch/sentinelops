# ADR-0008: S3 playbook Lambda, role and evidence store
Status: proposed (2026-12-05), Terraform validated, not planned or deployed

- **Context:** D8 auto-remediates a removed S3 Block Public Access setting. The playbook (`src/sentinelops/playbooks/s3_public_access.py`) runs as a Lambda invoked by the `s3-block-public-access-removed` EventBridge rule. AGENTS.md requires least-privilege IAM, no `*` resources without an ADR, and customer-managed keys at rest. Issue #2 listed the hardening items.
- **Decision:**
  - **Role:** one inline policy granting exactly the S3 calls the code makes. `tests/test_playbook_iam.py` maps every `s3.<call>(` in the code to its IAM action and fails if Terraform grants less, grants more, or grants a wildcard action. Evidence object actions are limited to `evidence/s3-public-access/*` in the evidence bucket.
  - **The one broad resource:** `s3:GetBucketPublicAccessBlock`, `s3:PutBucketPublicAccessBlock` and `s3:GetBucketTagging` on `arn:aws:s3:::*`, because any bucket can lose its Block Public Access. A `s3:ResourceAccount` condition limits them to buckets this account owns. The playbook can only turn Block Public Access *on*.
  - **Bound to the function:** the logs, evidence-object and target-bucket statements require `lambda:SourceFunctionArn` = the playbook function ([Lambda docs](https://docs.aws.amazon.com/lambda/latest/dg/permissions-source-function-arn.html)), so a role passed to any other Lambda cannot use them (Codex adversarial review, P1). The KMS and DLQ statements are not bound: Lambda's own KMS and SQS calls do not carry that key, and alone they cannot act on buckets or read evidence. The trust policy keeps `aws:SourceAccount` only; the Lambda docs do not say what `aws:SourceArn` Lambda sends on AssumeRole.
  - **Invocation:** the Lambda permission allows only the one rule ARN, from this account. The code also rejects events whose source, eventName or account do not match (issue #2), and logs every rejection as the `RejectedEvents` metric (CloudWatch Embedded Metric Format, so no `cloudwatch:PutMetricData` permission).
  - **Encryption:** a dedicated CMK for evidence, logs, the dead-letter queue and the Lambda environment (about $1/month). With `DRY_RUN=false` the code refuses to run without it.
  - **Tamper detection:** `detections/lambda-playbook-modified` alerts on code or configuration changes to `sentinelops-playbook-*` functions made outside `terraform-ci` (the allowlist and `DRY_RUN` live in the environment). Since issue #4 it also catches throttling, deletion and removal of the invoke permission; `eventbridge-detection-rule-tampered` and `kms-key-disabled-or-policy-changed` cover the trigger rule and the CMK.
  - **Starts in dry-run:** `playbook_dry_run` defaults to true.
- **Checks skipped, with reasons inline:**
  - CKV_AWS_117 (VPC): no VPC in the sandbox yet; the function calls only S3 APIs. Revisit with the network baseline.
  - CKV_AWS_272 (code signing): deferred; code is built by CI from the reviewed repo.
  - CKV_AWS_50 (X-Ray): would add `xray:Put*` to the role for little value on a one-call function.
  - CKV_AWS_115 (reserved concurrency): new accounts have a concurrency quota of 10, which leaves nothing to reserve.
  - CKV_AWS_18, CKV_AWS_144, CKV2_AWS_62 on the evidence bucket: access logs go to Log Archive in phase 2, one Region by decision (D4), no consumer for object notifications.
  - CKV_AWS_109/111/356 on the key policy: as ADR-0007.
- **Not done, with reason:** binding each allowlist entry to an account (issue #2 suggestion). The provenance check already pins the account, bucket names are global, and the list is owned by Terraform.
- **Consequences:** adding an S3 call to the playbook fails CI until the role grants it. The evidence bucket name includes the account id, so it is unique without a random suffix.
