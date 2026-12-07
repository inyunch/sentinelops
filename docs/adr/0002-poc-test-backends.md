# ADR-0002: POC test backends without an AWS account
Status: accepted (POC)
- **Context:** No paid accounts for the POC. The AWS Emulator could not be downloaded inside the build workspace (proxy blocked downloads.aws.com), and its security guidance says it never denies its own signed requests, so IAM, resource-policy, KMS-policy and SCP behavior cannot be tested on it.
- **Decision:** moto by default (CI and offline); the AWS Emulator via AWS_ENDPOINT_URL on the owner's machine. IAM, SCP and policy tests wait for phase 2 in a real sandbox account under the $30 cap.
- **Alternatives:** LocalStack (similar limits, and a licence change for some features); a real sandbox now (cost, and against the no-paid-accounts rule).
- **Consequences:** The POC proves playbook logic and rule fixtures, not authorization. Results must say so.
