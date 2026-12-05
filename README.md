# SentinelOps

> Multi-account AWS security baseline with detection-as-code and automated response. Also the landing zone for my other projects.
>
> Status: design phase. Results below are not measured yet.

## Business problem
Misconfigurations and leaked credentials are common breach entry points, and small teams cannot triage every alert.

## Success metric
Mean time to detect and to remediate, share of findings auto-remediated, and detection coverage of simulated attacks.

## Architecture
TBD — see `docs/04-architecture.md` once written.

## How to run
POC (no cloud account): `make setup && . .venv/bin/activate && make verify-fast`.
Playbook and rule tests run on moto. To also check every rule with TestEventPattern, use the AWS Emulator: docs/run-with-aws-emulator.md.
Results so far: `docs/06-results.md`. Cloud stack: phase 2.

## Cost
POC: $0. Phase 2 estimates (not measured): `docs/03-cost-model.md`.

## Results
TBD (not measured).

## Next steps
See `docs/STATUS.md`.
