# ADR-0004: One Region (us-east-1)
Status: accepted (D4, docs/01-prfaq.md, 2026-12-04)
- **Context:** GuardDuty, Config and Security Hub bill per Region. The SRA recommends enabling GuardDuty in every Region.
- **Decision:** Run everything in `us-east-1`. An SCP denies all other Regions, exempting global services (IAM, Organizations, STS, CloudFront, Route 53, Support, Budgets and similar).
- **Alternatives:** All Regions with detectors (SRA guidance; multiplies the continuous cost); a Region closer to the owner (fewer Bedrock models and Guardrails features).
- **Consequences:** A deliberate departure from SRA guidance, made for cost. Activity in a denied Region fails at the SCP, and the denial is logged, but no detector watches that Region.
