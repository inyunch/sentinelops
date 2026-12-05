# Run the tests against the AWS Emulator (your machine, no AWS account)

By default `make test` uses moto, an in-process mock. To run the same tests against AWS's own emulator (github.com/aws/aws-emulator):

1. Install it from the project's README: the .deb/.rpm package or the Docker image. The download host was blocked in the cloud workspace where this POC was built, so this step was not run there.
2. Start it on localhost only, with telemetry off and auth left on (never `--auth off`). It serves HTTPS on 127.0.0.1:9297 with a self-signed certificate.
3. In the same shell that runs the tests, use only emulator credentials:
   ```bash
   unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
   export AWS_CONFIG_FILE=~/.aws/emulator/9297/config
   export AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/9297/emulator_credentials
   export AWS_ENDPOINT_URL=https://127.0.0.1:9297
   make test
   ```
   If TLS fails, point `AWS_CA_BUNDLE` at the emulator's certificate as its README describes; do not disable verification.

Safety (from the emulator's security guidance):
- It never denies its own signed requests, so IAM, resource-policy, KMS key-policy and SCP behavior **cannot** be tested on it.
- Emulated code is not isolated and runs with your user's permissions. Test data only; never expose the port; keep it upgraded.

SentinelOps extra: with AWS_ENDPOINT_URL set, `tests/test_detections.py` also calls `TestEventPattern` for all 14 fixtures (skipped under moto, which does not implement it). Whether the emulator implements it is untested.
