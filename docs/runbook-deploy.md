# Runbook: deploy to the sandbox once, measure, tear down the same day

**Who:** the owner runs every step that touches AWS, including `plan`, `apply` and `destroy`. Agents never run these with real credentials.
**Where:** the **sandbox** account only, `us-east-1` (D4).
**Goal:** the first measured numbers for [`06-results.md`](06-results.md): whether the rules fire on real API calls, the S3 playbook's time to detect and time to remediate, and the real cost of a day.
**Budget:** about half a day of hands-on time, everything destroyed before the end of the day.

## 0. Prerequisites
- [x] **CloudTrail trail (was the #5 blocker).** EventBridge receives `AWS API Call via CloudTrail` events only when "a CloudTrail trail with logging" is enabled ([AWS docs](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html)). `infra/modules/cloudtrail` now creates a single-Region trail (read and write management events, global service events, log file validation) to a private, versioned, CMK-encrypted, TLS-only bucket with 7-day expiry. `evidence_force_destroy=true` also empties this bucket on teardown. After apply, check it with `aws cloudtrail get-trail-status --name sentinelops-trail` (IsLogging: true). Not yet verified against a real account.
- [ ] **Account:** a sandbox account with no production data. The CLI signs in as the IAM user `sandbox-admin` (AdministratorAccess, console password and MFA set by the owner), never as root. IAM Identity Center is not used: it needs an AWS Organization, and creating one ends the account's free plan. `aws login` turns the console sign-in into short-lived credentials, so there are no access keys:
  ```bash
  aws login --profile sandbox      # opens the browser; sign in as sandbox-admin
  export AWS_PROFILE=sandbox AWS_REGION=us-east-1
  aws sts get-caller-identity      # Arn must end in :user/sandbox-admin
  ```
  If `terraform plan` says it finds no credentials, export the session for Terraform first: `eval "$(aws configure export-credentials --profile sandbox --format env)"`.
- [ ] **Windows Git Bash:** run `export MSYS2_ENV_CONV_EXCL='*' MSYS_NO_PATHCONV=1` first. Otherwise Git Bash rewrites a secret key that contains `/` (every signed call from Python fails with `SignatureDoesNotMatch`) and arguments such as `/aws/lambda/...` (first deploy, 2026-12-11).
- [ ] **It is your own account:** `aws sts get-caller-identity` must show your personal sandbox account id and your own user or role. Compare the account id with the one in the console menu (top right) where you are signed in. Stop if it is any other account, for example a school or employer one.
- [ ] **Untracked variables:** `infra/envs/sandbox/terraform.tfvars`, never committed:
  ```hcl
  alert_emails       = ["you@example.com"]
  demo_target_bucket = true   # creates the test bucket for step 3
  playbook_dry_run   = true   # first pass is a dry run (D8)
  ```
- [ ] **Local gates pass:** `make verify-fast` is green, and the CI run for the commit is green.
- [ ] **Start time:** note it, for the cost check in step 6: `date -u +%FT%TZ`.

## 1. Init and plan (the owner)
```bash
cd infra/envs/sandbox
terraform init -backend-config="bucket=<state bucket>"
terraform plan -out=tfplan
```
**Expected:** `Plan: 73 to add, 0 to change, 0 to destroy` with one alert email and `demo_target_bucket = true`. That is:
- CloudTrail trail (#5): 10 (trail, bucket and its 6 settings, key, alias)
- alerts: 4, plus 1 per email
- budget: 1
- detection rules: 18 rules + 18 targets
- playbook: 16
- demo bucket: 5

Read the plan before applying. These need a human look:
- **IAM:** role `sentinelops-playbook-s3-public-access-role` and its inline policy (ADR-0008); Lambda permission for `events.amazonaws.com`.
- **KMS:** three keys and their key policies (ADR-0007, ADR-0008, and the trail key).
- **Resource policies:** the SNS topic policy, the evidence bucket policy (deny non-TLS).
- **Rule state:** `sentinelops-ec2-password-data-requested` has state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`.

Policy gate: `cd ../../.. && make verify` runs the conftest policies in `policy/` on this plan: required tags, private CMK-encrypted buckets, no wildcard IAM actions outside ADR-0007, a budget, no 0.0.0.0/0 ingress.

## 2. Apply (the owner)
```bash
terraform apply tfplan
terraform output
```
Confirm the SNS subscription email. Then set these variables for the next steps:
```bash
DEMO=$(terraform output -raw demo_target_bucket)
EVID=$(terraform output -raw evidence_bucket)
FN=$(terraform output -raw playbook_function_name)
```
**Expected tamper alerts from your own changes.** You apply as `sandbox-admin`, not `terraform-ci`, so the tamper rules (issue #4) treat your changes like anyone else's. Expect alert emails from `eventbridge-detection-rule-tampered` during apply and destroy (PutRule, PutTargets, RemoveTargets, DeleteRule), from `lambda-playbook-modified` in step 3b and at destroy, and from `kms-key-disabled-or-policy-changed` at destroy (ScheduleKeyDeletion). Note how many arrive: that is the noise a manual deploy would cause.

### 2b. Check every rule with AWS's own `TestEventPattern` (88 tests)
`make verify-fast` skips one `TestEventPattern` check per fixture, because moto does not implement the API. `TestEventPattern` is a stateless API call: it needs only `events:TestEventPattern`, not the deployed rules. Run it now, while the credentials are live, from the repo root:
```bash
cd ../../..
AWS_ENDPOINT_URL=https://events.us-east-1.amazonaws.com   .venv/bin/python -m pytest -q -rs tests/test_detections.py -k test_event_pattern_api_agrees   2>&1 | tee docs/evidence/test-event-pattern-$(date -u +%F).txt   # Windows: .venv/Scripts/python
cd infra/envs/sandbox
```
- `AWS_ENDPOINT_URL` lifts the skip and points the test's EventBridge client at the real endpoint. Keep the `-k` filter: the other tests use moto and must not get this variable.
- **Expected:** `88 passed`. Each test sends the fixture and the pattern exactly as committed and checks AWS's answer against the expected match.
- **If any fail:** keep the output as evidence and open an issue; do not edit a fixture or a pattern to make it pass. The AWS docs do not say whether the event's `account` must equal the caller's account (fixtures use `111122223333`). If every test fails on that, record it and open an issue.
- Redact the account id in the saved output before committing it.

## 3. Measure the S3 playbook
### 3a. Dry run (playbook_dry_run = true)
```bash
aws s3api delete-public-access-block --bucket "$DEMO"
sleep 120
aws s3api get-public-access-block --bucket "$DEMO"
aws s3 ls "s3://$EVID/evidence/s3-public-access/$DEMO/"
aws s3 cp "s3://$EVID/evidence/s3-public-access/$DEMO/<event-id>.json" - | jq .
```
**Expected:**
- `get-public-access-block` fails with `NoSuchPublicAccessBlockConfiguration`, because a dry run changes nothing.
- The evidence shows `"action": "planned"` and `"dry_run": true`.

Then restore the bucket's block with `terraform apply` (it puts the setting back).

### 3b. Remediation (playbook_dry_run = false)
Set `playbook_dry_run = false` in `terraform.tfvars`, then run `terraform plan -out=tfplan` and `terraform apply tfplan`. Expected change: 1 to change (the Lambda environment). Then repeat this **5 times**, waiting about 2 minutes between runs:
```bash
aws s3api delete-public-access-block --bucket "$DEMO"
sleep 120
aws s3api get-public-access-block --bucket "$DEMO" --query PublicAccessBlockConfiguration
```
**Expected:** all four settings are `true` again, and the evidence shows `"action": "remediated"`.

### 3c. Timings for each run
```bash
# When the attack happened and when the fix landed (CloudTrail, 1-second resolution):
aws cloudtrail lookup-events --lookup-attributes AttributeKey=ResourceName,AttributeValue="$DEMO" \
  --max-results 50 --query 'Events[].[EventTime,EventName,Username]' --output table
# When the playbook started (Lambda START lines):
aws logs filter-log-events --log-group-name "/aws/lambda/$FN" --filter-pattern START \
  --query 'events[].[timestamp,message]' --output text
# Rule matches and failed deliveries (should be 0):
for m in MatchedEvents FailedInvocations; do
  aws cloudwatch get-metric-statistics --namespace AWS/Events --metric-name $m \
    --dimensions Name=RuleName,Value=sentinelops-s3-block-public-access-removed \
    --start-time "$(date -u -d '-3 hours' +%FT%TZ)" --end-time "$(date -u +%FT%TZ)" \
    --period 3600 --statistics Sum --output text
done
# Rejected events (should be 0):
aws cloudwatch get-metric-statistics --namespace SentinelOps/Playbooks --metric-name RejectedEvents \
  --dimensions Name=Playbook,Value=s3-public-access \
  --start-time "$(date -u -d '-3 hours' +%FT%TZ)" --end-time "$(date -u +%FT%TZ)" \
  --period 3600 --statistics Sum --output text
```
For each run, record:
- **Time to detect:** Lambda START minus the `DeleteBucketPublicAccessBlock` EventTime.
- **Time to remediate:** the `PutBucketPublicAccessBlock` EventTime minus the `DeleteBucketPublicAccessBlock` EventTime.
- **Alert latency:** when the SNS email arrived, against the same EventTime.

With 5 runs, report n, the median and the maximum. A p90 needs more runs, so say so.

### 3d. Tamper alerts (issue #4)
Switch the playbook off and on again, then check that both tamper rules fired:
```bash
aws lambda put-function-concurrency --function-name "$FN" --reserved-concurrent-executions 0
aws lambda delete-function-concurrency --function-name "$FN"
aws events disable-rule --name sentinelops-ec2-ami-made-public
aws events enable-rule --name sentinelops-ec2-ami-made-public
terraform plan   # expect: No changes
```
**Expected:** one alert from `lambda-playbook-modified` (PutFunctionConcurrency; the delete call matches the `DeleteFunction` prefix, so expect a second) and one from `eventbridge-detection-rule-tampered` (DisableRule; EnableRule does not match). Check `MatchedEvents` for both rules as in 3c. `kms-key-disabled-or-policy-changed` is checked only by the destroy in step 6: disabling a live key would break the playbook and the alerts.

## 4. Measure detection on the attack set (Stratus Red Team)
These need the trail from #5 (write events) plus the rules deployed above. Run them one at a time and clean each one up right away:
```bash
for t in aws.persistence.iam-create-admin-user aws.persistence.iam-backdoor-role \
         aws.exfiltration.ec2-share-ebs-snapshot aws.exfiltration.s3-backdoor-bucket-policy \
         aws.defense-evasion.cloudtrail-stop aws.credential-access.ec2-get-password-data; do
  stratus detonate "$t" && sleep 300 && stratus cleanup "$t"
done
stratus status   # everything COLD
```
**Credentials:** `aws login` sessions are short. Export fresh credentials before every `detonate` and `cleanup` (first run, 2026-12-11: the session expired mid-loop, a cleanup failed and left a shared snapshot until a manual `stratus cleanup`). After the loop, `stratus status` must show nothing WARM or DETONATED.
Then, for each rule, check `MatchedEvents` (the same command as 3c, with `RuleName=sentinelops-<rule-id>`), and the alert emails.

**Also run** `aws.credential-access.ec2-get-password-data` (D10 #8): the trail logs read management events and the rule has the read-only state, so it is measurable (added to the loop above; left out of the first run by mistake).

**Not measurable in this run** (record them as such):
- `ec2-instance-credentials-exfiltrated` and `guardduty-iam-credential-finding`: GuardDuty is not in this Terraform.
- `iam-key-quarantine-attached`: only AWS attaches that policy; never leak a real key to trigger it.

Coverage for this run = rules that matched / items run. This run can measure 7 of the 10 D10 items: the 5 Stratus techniques above, ec2-get-password-data, and the scripted Block Public Access event (step 3). Of the other 3:
- 2 need GuardDuty or an AWS-attached policy (listed above).
- 1 is the documented gap (`ec2-enumerate-from-instance`).

The full 10-item run is phase 2.

## 5. Expected cost
Estimates, not measured, from the AWS pricing pages (Nov 2026) and [`03-cost-model.md`](03-cost-model.md). Step 6 replaces them with the bill.

| Item | Per hour | Per day | Assumption |
|---|---|---|---|
| 3 KMS keys (evidence, playbook, trail) | ~$0.004 | ~$0.10 | $1/key-month, prorated hourly. Keys pending deletion are [not charged](https://aws.amazon.com/kms/pricing/) |
| EventBridge (AWS service events on the default bus), SNS email, Lambda, SQS, Budgets | ~$0 | ~$0 | Free or within the free tier at a few hundred events |
| S3 evidence, demo and trail buckets, CloudWatch Logs | <$0.01 | <$0.05 | KB of data. The trail's first copy of management events is [free](https://aws.amazon.com/cloudtrail/pricing/) |
| **This Terraform stack** | **<$0.01** | **<$0.15** | |
| Stratus techniques above | n/a | not estimated | Short-lived IAM users and roles, one EBS volume and snapshot, a trail and buckets; each cleaned up within minutes |

The $30 budget alert (50/80/100%) is the backstop while the stack is up.

## 6. Tear down the same day (the owner), and prove nothing is billing
```bash
stratus cleanup --all && stratus status            # everything COLD
cd infra/envs/sandbox
terraform apply -var evidence_force_destroy=true    # 1 to change: lets destroy empty the versioned evidence bucket
terraform destroy                                   # expect: everything the apply created (73 on 2026-12-11)
```
**Verify:** run these. Each must be empty, except that the KMS keys show `PendingDeletion`.
```bash
aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=SentinelOps \
  --query 'ResourceTagMappingList[].ResourceARN'      # may lag a few minutes; only kms keys may remain
aws lambda list-functions --query "Functions[?starts_with(FunctionName,'sentinelops')].FunctionName"
aws events list-rules --name-prefix sentinelops --query 'Rules[].Name'
aws s3api list-buckets --query "Buckets[?starts_with(Name,'sentinelops')].Name"
aws logs describe-log-groups --log-group-name-prefix /aws/lambda/sentinelops --query 'logGroups[].logGroupName'
aws sqs list-queues --queue-name-prefix sentinelops
aws sns list-topics --query "Topics[?contains(TopicArn,'sentinelops')]"
aws budgets describe-budgets --account-id "$(aws sts get-caller-identity --query Account --output text)" \
  --query "Budgets[?starts_with(BudgetName,'sentinelops')].BudgetName"
aws kms list-aliases --query "Aliases[?starts_with(AliasName,'alias/sentinelops')]"   # empty: aliases are deleted
# For each key ARN from the plan or the state output: expect PendingDeletion (not billed)
aws kms describe-key --key-id <key-arn> --query KeyMetadata.KeyState
```
**Billing check**, the next day and again after 2 days (costs show up late). Each Cost Explorer API call costs $0.01:
```bash
aws ce get-cost-and-usage --time-period Start=<deploy day>,End=<day after teardown> \
  --granularity DAILY --metrics UnblendedCost --group-by Type=DIMENSION,Key=SERVICE
```
**Expected:** a few cents, mostly KMS. Anything still accruing after teardown day means a resource was left behind: find it with the commands above.

The budget alert is destroyed with the stack. If the account stays open, keep the billing check as the safety net.

## 7. Record the results
Put the measured numbers in [`06-results.md`](06-results.md):
- n, median and max time to detect and to remediate
- rules matched / techniques run
- the day's cost from Cost Explorer

Link each one to a saved command output in `docs/evidence/` (redact the account id and email addresses). Update [`STATUS.md`](STATUS.md) and the README results table. Never commit `terraform.tfvars`, `tfplan` or any state file.
