# ADR-0005: Detection services and scope
Status: accepted (D3, D5, D6, docs/01-prfaq.md, 2026-12-04)
- **Context:** Most of the idle cost is continuous detection. The new Security Hub (Essentials) bundles a service-linked Config recorder that cannot be stopped, only deleted.
- **Decision:** Security Hub CSPM with the FSBP standard only; GuardDuty foundational + S3 Protection; Config continuous recording of S3 buckets, EC2 instances and security groups, and IAM users, roles and policies (IAM types in the home Region only).
- **Alternatives:** Security Hub Essentials (OCSF, $3.75 per resource unit, recorder cannot be stopped); GuardDuty Runtime, EKS, RDS and Malware plans; recording every resource type.
- **Consequences:** Between demos, GuardDuty can be suspended and the Config recorder stopped while keeping history. The attack set in `detections/coverage.yml` uses only CloudTrail- and S3-based signals that these plans cover.
