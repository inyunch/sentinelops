# ADR-0006: Response automation levels and the allowlist
Status: accepted (D8, chosen by the owner, docs/01-prfaq.md, 2026-12-04)
- **Context:** Fully automatic remediation can cause outages (AWS warns that blocking public S3 access can break a website). Deactivating a key breaks whatever uses it. Changing security groups does not cut tracked connections.
- **Decision:** S3 Block Public Access is restored automatically. A leaked key gets a deny policy and a tag automatically, and is deactivated only after a human approves. A compromised EC2 instance is snapshotted, then isolated in two steps automatically; anything further waits for approval. A bucket is exempt only with the tag `sentinelops:allow-public=true` AND an entry in the Terraform-managed `ALLOWLISTED_BUCKETS`.
- **Alternatives:** Everything automatic (best numbers, outage risk); everything waits for approval (auto-remediated share near 0%); exempting a bucket on the tag alone (anyone who can tag a bucket could exempt it).
- **Consequences:** The headline metric is "remediated or contained within N minutes"; approval time is not counted in MTTR. The allowlist change needs a Terraform PR, so it is reviewed.
