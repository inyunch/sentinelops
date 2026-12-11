"""The S3 playbook's Terraform role grants exactly the S3 calls the code makes (issue #2, least privilege)."""
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PLAYBOOK = REPO / "src" / "sentinelops" / "playbooks" / "s3_public_access.py"
MODULE = REPO / "infra" / "modules" / "playbook_s3"

# boto3 S3 client method -> IAM action. A new call in the playbook fails the test until it is mapped
# here AND granted in Terraform.
S3_ACTIONS = {
    "head_object": "s3:GetObject",
    "get_object": "s3:GetObject",
    "put_object": "s3:PutObject",
    "get_object_tagging": "s3:GetObjectTagging",
    "put_object_tagging": "s3:PutObjectTagging",
    "get_public_access_block": "s3:GetBucketPublicAccessBlock",
    "put_public_access_block": "s3:PutBucketPublicAccessBlock",
    "get_bucket_tagging": "s3:GetBucketTagging",
}
EVIDENCE_ACTIONS = {"s3:GetObject", "s3:PutObject", "s3:GetObjectTagging", "s3:PutObjectTagging"}


def tf() -> str:
    """The execution role's policy document only (key and bucket policies are not the role's grants)."""
    text = "\n".join(p.read_text() for p in sorted(MODULE.glob("*.tf")))
    m = re.search(r'data "aws_iam_policy_document" "playbook" \{(.*?)\n\}\n', text, re.S)
    assert m, "role policy document missing"
    return m.group(1)


def granted_actions(text: str) -> set[str]:
    out = set()
    for block in re.findall(r"actions\s*=\s*\[([^\]]*)\]", text):
        out |= set(re.findall(r'"([^"]+)"', block))
    return out


def test_every_s3_call_in_the_playbook_is_mapped():
    calls = set(re.findall(r"\bs3\.([a-z_]+)\(", PLAYBOOK.read_text()))
    assert calls, "no s3 calls found"
    assert calls <= S3_ACTIONS.keys(), f"unmapped S3 calls: {sorted(calls - S3_ACTIONS.keys())}"


def test_role_grants_every_action_the_playbook_needs():
    calls = set(re.findall(r"\bs3\.([a-z_]+)\(", PLAYBOOK.read_text()))
    needed = {S3_ACTIONS[c] for c in calls} | {"kms:GenerateDataKey", "kms:Decrypt"}
    granted = granted_actions(tf())
    assert needed <= granted, f"missing: {sorted(needed - granted)}"


def test_role_grants_nothing_else_and_no_wildcard_action():
    granted = granted_actions(tf())
    allowed = set(S3_ACTIONS.values()) | {"s3:ListBucket", "kms:GenerateDataKey", "kms:Decrypt", "logs:CreateLogStream",
                                          "logs:PutLogEvents", "sqs:SendMessage"}
    assert not any("*" in a for a in granted), f"wildcard action: {granted}"
    assert granted <= allowed, f"extra actions: {sorted(granted - allowed)}"


def test_evidence_object_actions_are_scoped_to_the_playbook_prefix():
    text = tf()
    stmt = re.search(r'sid\s*=\s*"EvidenceObjects"(.*?)\n  }', text, re.S)
    assert stmt, "EvidenceObjects statement missing"
    assert granted_actions(stmt.group(1)) == EVIDENCE_ACTIONS
    assert "/evidence/s3-public-access/*" in stmt.group(1)


def test_bucket_actions_are_limited_to_this_account():
    stmt = re.search(r'sid\s*=\s*"TargetBuckets"(.*?)\n  }', tf(), re.S)
    assert stmt, "TargetBuckets statement missing"
    assert "s3:ResourceAccount" in stmt.group(1)


def statement(sid: str) -> str:
    m = re.search(rf'sid\s*=\s*"{sid}"(.*?)\n  }}', tf(), re.S)
    assert m, f"{sid} statement missing"
    return m.group(1)


def test_head_object_on_missing_evidence_returns_404_not_403():
    # First sandbox deploy (2026-12-10): without s3:ListBucket, S3 answers HeadObject on a missing key with
    # 403, not 404, so the playbook failed on every new event and the event went to the DLQ. moto does not
    # enforce IAM, so only this policy test can catch it. ListBucket is limited to the evidence bucket; no
    # s3:prefix condition, because HeadObject carries no prefix and such a grant would never apply.
    if "head_object" not in PLAYBOOK.read_text():
        pytest.skip("playbook no longer calls head_object")
    body = statement("EvidenceList")
    assert granted_actions(body) == {"s3:ListBucket"}
    assert "resources = [local.evidence_arn]" in body
    assert not re.search(r'variable\s*=\s*"s3:prefix"', body)


@pytest.mark.parametrize("sid", ["Logs", "EvidenceObjects", "EvidenceList", "TargetBuckets"])
def test_role_grants_only_work_from_the_playbook_function(sid):
    # Codex adversarial review (P1): any Lambda given this role could use its grants and skip the handler's
    # provenance and allowlist checks. lambda:SourceFunctionArn binds them to the playbook function.
    # (Not on PlaybookKey/DeadLetter: Lambda's own KMS and SQS calls do not carry this key.)
    body = statement(sid)
    assert "lambda:SourceFunctionArn" in body and "local.function_arn" in body


ALERTS = REPO / "infra" / "modules" / "alerts" / "main.tf"


def test_alert_key_lets_eventbridge_publish_without_source_conditions():
    # Codex adversarial review (P1): SNS docs: aws:SourceAccount/aws:SourceArn in the KMS key policy are not
    # supported for EventBridge-to-encrypted-topic, so detection alerts would fail to publish.
    text = ALERTS.read_text()
    eb = re.search(r'sid\s*=\s*"EventBridgeUsesKeyForSns"(.*?)\n  }', text, re.S)
    assert eb, "EventBridgeUsesKeyForSns statement missing"
    assert "events.amazonaws.com" in eb.group(1) and "condition" not in eb.group(1)
    budgets = re.search(r'sid\s*=\s*"BudgetsUsesKeyForSns"(.*?)\n  }', text, re.S)
    assert budgets and "aws:SourceAccount" in budgets.group(1)
