# Agent instructions

Instructions for AI coding agents working in this repo.

## Project rules
### Commands
- `make verify-fast`: lint, format, IaC scan, secrets scan, unit tests.
- `make verify`: verify-fast plus the conftest policies on the terraform plan (needs sandbox credentials).
- `terraform -chdir=infra/envs/sandbox plan -out=tfplan` is OK to run. `apply` and `destroy` are run only by the owner.
### Infra rules
- Every cloud resource in Terraform; no click-ops.
- Least-privilege IAM; no wildcard actions without an ADR in docs/adr/.
- Encrypt at rest with KMS keys; workloads in private subnets; no public buckets.
- Tag every resource: Project, Owner, Env, CostCenter. A budget alert must exist in Terraform.
- CI: GitHub Actions with OIDC only; never add long-lived cloud keys anywhere.
### Definition of Done
- Done = `make verify` passes; put the command and the last 20 lines of output in the PR body.
- Never delete, skip, or weaken existing tests to make them pass.
- IaC changes: summarize the plan's adds/changes/destroys; flag any IAM, security group, KMS, or backend change.
### Data and honesty
- Never invent results, metrics, or costs. Unmeasured: `TBD (not measured)`.
- Cost numbers cite source, date, and assumptions.
- No account ids, names or emails in committed evidence; redact them.
### README order (do not change)
Business problem -> Metric -> Architecture -> How to run -> Cost -> Results -> Next steps.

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
