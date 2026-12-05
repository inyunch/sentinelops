# ADR-0001: Detection rule format
Status: accepted (D9, docs/01-prfaq.md, 2026-12-04)
- **Context:** Rules must be reviewable in Git and testable in CI before deploy.
- **Decision:** Sigma-style YAML metadata (including ATT&CK and NIST CSF 2.0 IDs) plus native EventBridge JSON patterns and JSON fixtures. Unit tests use an offline matcher; when AWS_ENDPOINT_URL is set, tests also call `TestEventPattern`.
- **Alternatives:** pure Sigma plus a converter (portable, but the converter becomes a second product); patterns written inline in Terraform (no fixtures).
- **Consequences:** The offline matcher implements a subset and must fail loudly on anything else (FR9). `TestEventPattern` is the source of truth.
