# Agent instructions

Instructions for AI coding agents working in this repo.

## Code Review Rules
### Security (P0/P1)
- IAM: no `*` actions or resources without a documented justification in docs/adr/; OIDC trust policies must scope the `sub` claim to a specific repo and ref.
- Network: no 0.0.0.0/0 ingress except on load balancers on 443.
- No secrets, tfstate, or .env content in code, logs, or outputs.
- Data at rest is encrypted with customer-managed keys.
### Correctness
- Every behavior change has a test that fails without the change.
- Flag any test that was deleted, skipped, or had assertions weakened.
- Claims in docs/06-results.md must point to a command output, log, or dashboard.
### Out of scope for review
- Formatting and lint issues (enforced in CI and hooks).
