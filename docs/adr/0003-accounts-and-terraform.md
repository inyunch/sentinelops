# ADR-0003: Four accounts, pure Terraform, no Control Tower
Status: accepted (D1, D2, docs/01-prfaq.md, 2026-12-04)
- **Context:** The brief asked for management, security and sandbox accounts. The AWS SRA separates Security Tooling from Log Archive. Control Tower landing zone 3.x records every resource type continuously with Config, which raises cost when Terraform creates and destroys resources often.
- **Decision:** Four accounts (management, Security Tooling, Log Archive, sandbox) under AWS Organizations, all in Terraform. Security Tooling is the delegated admin for GuardDuty, Security Hub CSPM, Config, the org trail and root access management.
- **Alternatives:** Three accounts (logs and tooling share an account, which weakens separation for no saving); Control Tower or Landing Zone Accelerator (what a production org of 10+ accounts would use).
- **Consequences:** More Terraform to write and review; the Config scope and cost stay under our control. The extra account costs nothing.
