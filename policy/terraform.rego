# Plan policies for `make verify` (conftest test tfplan.json -p policy/).
# They enforce the infra rules in AGENTS.md on the terraform plan JSON:
#   tags on every resource, private and CMK-encrypted buckets, no wildcard IAM actions without an ADR,
#   a budget alert, and no 0.0.0.0/0 ingress.
# Bucket names and policy JSON are unknown at plan time, so bucket and IAM checks read the plan's
# `configuration` block (references and constant values) instead of the planned values.
package main

import rego.v1

required_tags := {"Project", "Owner", "Env", "CostCenter"}

# Allow statements that may use a wildcard action, each backed by an ADR: [module, sid].
# "*" as module: every key policy gives the account root kms:* (AccountAdmin, ADR-0007).
# The service statements use kms:GenerateDataKey*, as in AWS's documented key policies (ADR-0007).
wildcard_action_statements := {
	["*", "AccountAdmin"],
	["alerts", "EventBridgeUsesKeyForSns"],
	["alerts", "BudgetsUsesKeyForSns"],
	["cloudtrail", "CloudTrailEncryptLogsForThisTrail"],
}

wildcard_allowed(module, sid) if ["*", sid] in wildcard_action_statements

wildcard_allowed(module, sid) if [module, sid] in wildcard_action_statements

created contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	"create" in rc.change.actions
}

# Every configured resource, with the module it is declared in ("" for the root module).
config_resources contains {"module": "", "r": r} if {
	some r in input.configuration.root_module.resources
}

config_resources contains {"module": name, "r": r} if {
	some name, call in input.configuration.root_module.module_calls
	some r in call.module.resources
}

# --- Tags -------------------------------------------------------------------------------------------

deny contains msg if {
	some rc in created
	after := rc.change.after
	"tags_all" in object.keys(after)
	missing := required_tags - {k | some k, _ in object.get(after, "tags_all", {})}
	count(missing) > 0
	msg := sprintf("%s: missing required tags %v", [rc.address, sort(missing)])
}

# --- S3: private and CMK-encrypted ------------------------------------------------------------------

buckets contains {"module": c.module, "name": c.r.name} if {
	some c in config_resources
	c.r.mode == "managed"
	c.r.type == "aws_s3_bucket"
}

# A companion resource (public access block, encryption) that points at the bucket.
refers_to_bucket(c, b) if {
	c.module == b.module
	sprintf("aws_s3_bucket.%s", [b.name]) in c.r.expressions.bucket.references
}

full_block(e) if {
	e.block_public_acls.constant_value == true
	e.block_public_policy.constant_value == true
	e.ignore_public_acls.constant_value == true
	e.restrict_public_buckets.constant_value == true
}

deny contains msg if {
	some b in buckets
	not has_full_block(b)
	msg := sprintf("bucket %s.%s: no public access block with all four settings true", [b.module, b.name])
}

has_full_block(b) if {
	some c in config_resources
	c.r.type == "aws_s3_bucket_public_access_block"
	refers_to_bucket(c, b)
	full_block(c.r.expressions)
}

deny contains msg if {
	some b in buckets
	not has_cmk_encryption(b)
	msg := sprintf("bucket %s.%s: no SSE-KMS encryption with a customer-managed key", [b.module, b.name])
}

has_cmk_encryption(b) if {
	some c in config_resources
	c.r.type == "aws_s3_bucket_server_side_encryption_configuration"
	refers_to_bucket(c, b)
	some rule in c.r.expressions.rule
	some sse in rule.apply_server_side_encryption_by_default
	sse.sse_algorithm.constant_value == "aws:kms"
	count(object.get(sse, ["kms_master_key_id", "references"], [])) > 0
}

# --- IAM and key policies: no wildcard actions in Allow statements ---------------------------------

deny contains msg if {
	some c in config_resources
	c.r.type == "aws_iam_policy_document"
	some s in c.r.expressions.statement
	object.get(s, ["effect", "constant_value"], "Allow") == "Allow"
	some a in object.get(s, ["actions", "constant_value"], [])
	contains(a, "*")
	not wildcard_allowed(c.module, object.get(s, ["sid", "constant_value"], ""))
	msg := sprintf("%s (%s) statement %q: wildcard action %q needs an ADR", [c.r.address, c.module, object.get(s, ["sid", "constant_value"], "?"), a])
}

# --- Budget alert -----------------------------------------------------------------------------------

deny contains "no aws_budgets_budget in the plan: a budget alert must exist in Terraform" if {
	count([rc | some rc in created; rc.type == "aws_budgets_budget"]) == 0
}

# --- Network: no 0.0.0.0/0 ingress ------------------------------------------------------------------

deny contains msg if {
	some rc in created
	rc.type == "aws_security_group"
	some rule in object.get(rc.change.after, "ingress", [])
	"0.0.0.0/0" in object.get(rule, "cidr_blocks", [])
	msg := sprintf("%s: ingress from 0.0.0.0/0 (only load balancers on 443, with an ADR)", [rc.address])
}

deny contains msg if {
	some rc in created
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.change.after.cidr_ipv4 == "0.0.0.0/0"
	msg := sprintf("%s: ingress from 0.0.0.0/0 (only load balancers on 443, with an ADR)", [rc.address])
}
