# ADR-0001: Detection rule format
Status: proposed (POC)
- **Context:** Rules must be reviewable in Git and testable in CI before deploy.
- **Decision:** Sigma-style YAML metadata plus native EventBridge JSON patterns and JSON fixtures. Unit tests use an offline matcher; when AWS_ENDPOINT_URL is set, tests also call `TestEventPattern`.
- **Alternatives:** pure Sigma plus a converter (portable, but the converter becomes a second product); patterns written inline in Terraform (no fixtures).
- **Consequences:** The offline matcher implements a subset and must fail loudly on anything else (FR9). `TestEventPattern` is the source of truth.
