"""The S3 playbook's Terraform role grants exactly the S3 calls the code makes (issue #2, least privilege)."""
import re
from pathlib import Path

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
    allowed = set(S3_ACTIONS.values()) | {"kms:GenerateDataKey", "kms:Decrypt", "logs:CreateLogStream",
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
