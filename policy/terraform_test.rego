# Unit tests for terraform.rego: `conftest verify -p policy/`. Each rule has a case that must fail.
package main

import rego.v1

tags := {"Project": "SentinelOps", "Owner": "o", "Env": "sandbox", "CostCenter": "c"}

budget := {"address": "module.budget.aws_budgets_budget.monthly", "mode": "managed", "type": "aws_budgets_budget",
	"change": {"actions": ["create"], "after": {"tags_all": tags}}}

good_bucket_config := {"root_module": {"resources": [
	{"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "expressions": {}},
	{"address": "aws_s3_bucket_public_access_block.b", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "b",
		"expressions": {
		"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]},
		"block_public_acls": {"constant_value": true}, "block_public_policy": {"constant_value": true},
		"ignore_public_acls": {"constant_value": true}, "restrict_public_buckets": {"constant_value": true},
	}},
	{"address": "aws_s3_bucket_server_side_encryption_configuration.b", "mode": "managed",
		"type": "aws_s3_bucket_server_side_encryption_configuration", "name": "b", "expressions": {
		"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]},
		"rule": [{"apply_server_side_encryption_by_default": [{
			"sse_algorithm": {"constant_value": "aws:kms"},
			"kms_master_key_id": {"references": ["aws_kms_key.k.arn", "aws_kms_key.k"]},
		}]}],
	}},
]}}

base := {"resource_changes": [budget], "configuration": good_bucket_config}

with_config_resources(extra) := {"resource_changes": [budget], "configuration": {"root_module": {
	"resources": array.concat(good_bucket_config.root_module.resources, extra)}}}

policy_doc(stmt) := {"address": "data.aws_iam_policy_document.p", "mode": "data", "type": "aws_iam_policy_document",
	"name": "p", "expressions": {"statement": [stmt]}}

test_compliant_plan_passes if {
	count(deny) == 0 with input as base
}

test_missing_tag_denied if {
	r := {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue",
		"change": {"actions": ["create"], "after": {"tags_all": {"Project": "SentinelOps"}}}}
	inp := {"resource_changes": [budget, r], "configuration": good_bucket_config}
	some msg in deny with input as inp
	contains(msg, "aws_sqs_queue.q: missing required tags")
}

test_bucket_without_public_access_block_denied if {
	inp := with_config_resources([{"address": "aws_s3_bucket.open", "mode": "managed", "type": "aws_s3_bucket", "name": "open", "expressions": {}}])
	some msg in deny with input as inp
	contains(msg, "bucket .open: no public access block")
}

test_partial_public_access_block_denied if {
	resources := [r |
		some r0 in good_bucket_config.root_module.resources
		r := json.patch(r0, [{"op": "replace", "path": "/expressions/block_public_policy", "value": {"constant_value": false}}])
		r0.type == "aws_s3_bucket_public_access_block"
	]
	others := [r | some r in good_bucket_config.root_module.resources; r.type != "aws_s3_bucket_public_access_block"]
	inp := {"resource_changes": [budget], "configuration": {"root_module": {"resources": array.concat(others, resources)}}}
	some msg in deny with input as inp
	contains(msg, "bucket .b: no public access block")
}

test_bucket_with_aes256_denied if {
	others := [r | some r in good_bucket_config.root_module.resources; r.type != "aws_s3_bucket_server_side_encryption_configuration"]
	sse := {"address": "x", "mode": "managed", "type": "aws_s3_bucket_server_side_encryption_configuration", "name": "b", "expressions": {
		"bucket": {"references": ["aws_s3_bucket.b"]},
		"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": {"constant_value": "AES256"}}]}],
	}}
	inp := {"resource_changes": [budget], "configuration": {"root_module": {"resources": array.concat(others, [sse])}}}
	some msg in deny with input as inp
	contains(msg, "bucket .b: no SSE-KMS encryption")
}

test_wildcard_action_denied if {
	inp := with_config_resources([policy_doc({"sid": {"constant_value": "Bad"}, "actions": {"constant_value": ["s3:*"]}})])
	some msg in deny with input as inp
	contains(msg, "wildcard action \"s3:*\"")
}

test_wildcard_in_deny_statement_allowed if {
	inp := with_config_resources([policy_doc({"sid": {"constant_value": "DenyInsecureTransport"},
		"effect": {"constant_value": "Deny"}, "actions": {"constant_value": ["s3:*"]}})])
	count(deny) == 0 with input as inp
}

test_adr_statement_allowed_only_in_its_module if {
	stmt := {"sid": {"constant_value": "CloudTrailEncryptLogsForThisTrail"}, "actions": {"constant_value": ["kms:GenerateDataKey*"]}}
	doc := policy_doc(stmt)
	ok := {"resource_changes": [budget], "configuration": {"root_module": {"resources": good_bucket_config.root_module.resources,
		"module_calls": {"cloudtrail": {"module": {"resources": [doc]}}}}}}
	count(deny) == 0 with input as ok
	elsewhere := {"resource_changes": [budget], "configuration": {"root_module": {"resources": good_bucket_config.root_module.resources,
		"module_calls": {"alerts": {"module": {"resources": [doc]}}}}}}
	count(deny) == 1 with input as elsewhere
}

test_adr_backed_key_admin_wildcard_allowed if {
	inp := with_config_resources([policy_doc({"sid": {"constant_value": "AccountAdmin"}, "actions": {"constant_value": ["kms:*"]}})])
	count(deny) == 0 with input as inp
}

test_missing_budget_denied if {
	inp := {"resource_changes": [], "configuration": good_bucket_config}
	some msg in deny with input as inp
	startswith(msg, "no aws_budgets_budget")
}

test_open_ingress_denied if {
	sg := {"address": "aws_security_group.sg", "mode": "managed", "type": "aws_security_group",
		"change": {"actions": ["create"], "after": {"tags_all": tags, "ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}}}
	inp := {"resource_changes": [budget, sg], "configuration": good_bucket_config}
	some msg in deny with input as inp
	contains(msg, "aws_security_group.sg: ingress from 0.0.0.0/0")
}
