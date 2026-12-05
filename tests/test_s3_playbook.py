import json

import boto3
import pytest

from sentinelops.playbooks import s3_public_access as pb

EVIDENCE = "sentinelops-evidence-test"
TARGET = "demo-data"


def event(bucket=TARGET, eid="evt-1"):
    return {"id": eid, "detail": {"requestParameters": {"bucketName": bucket}}}


@pytest.fixture
def s3(aws, monkeypatch):
    c = boto3.client("s3")
    for b in (EVIDENCE, TARGET):
        c.create_bucket(Bucket=b)
    monkeypatch.setenv("EVIDENCE_BUCKET", EVIDENCE)
    monkeypatch.delenv("EVIDENCE_KMS_KEY_ID", raising=False)
    return c


def evidence(s3, key):
    return json.loads(s3.get_object(Bucket=EVIDENCE, Key=key)["Body"].read())


def no_block(s3):
    try:
        s3.get_public_access_block(Bucket=TARGET)
        return False
    except s3.exceptions.ClientError:
        return True


def test_dry_run_is_default_and_changes_nothing(s3, monkeypatch):
    monkeypatch.delenv("DRY_RUN", raising=False)
    out = pb.handler(event(), s3=s3)
    assert out["action"] == "planned"
    assert no_block(s3)
    assert evidence(s3, out["evidence"])["dry_run"] is True


def test_remediates_when_dry_run_off(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    out = pb.handler(event(), s3=s3)
    assert out["action"] == "remediated"
    cfg = s3.get_public_access_block(Bucket=TARGET)["PublicAccessBlockConfiguration"]
    assert cfg == pb.FULL_BLOCK
    assert evidence(s3, out["evidence"])["before"] is None  # before-state captured first


def test_allowlisted_bucket_is_skipped_with_evidence(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    s3.put_bucket_tagging(Bucket=TARGET, Tagging={"TagSet": [{"Key": pb.ALLOW_TAG[0], "Value": "true"}]})
    out = pb.handler(event(), s3=s3)
    assert out["action"] == "skipped-allowlisted"
    assert no_block(s3)
    assert evidence(s3, out["evidence"])["action"] == "skipped-allowlisted"


def test_repeat_event_is_idempotent(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    first = pb.handler(event(), s3=s3)
    s3.delete_public_access_block(Bucket=TARGET)  # someone removes it again under the same event id
    second = pb.handler(event(), s3=s3)
    assert first["action"] == "remediated"
    assert second["action"] == "already-handled"
    assert len(s3.list_objects_v2(Bucket=EVIDENCE)["Contents"]) == 1


def test_already_blocked_bucket_needs_no_change(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    s3.put_public_access_block(Bucket=TARGET, PublicAccessBlockConfiguration=pb.FULL_BLOCK)
    assert pb.handler(event(), s3=s3)["action"] == "no-change-needed"


def test_event_without_bucket_is_rejected(s3):
    with pytest.raises(ValueError):
        pb.handler({"id": "x", "detail": {}}, s3=s3)


def test_evidence_uses_cmk_when_configured(s3, monkeypatch):
    kms = boto3.client("kms")
    key_id = kms.create_key()["KeyMetadata"]["KeyId"]
    monkeypatch.setenv("EVIDENCE_KMS_KEY_ID", key_id)
    out = pb.handler(event(eid="evt-kms"), s3=s3)
    head = s3.head_object(Bucket=EVIDENCE, Key=out["evidence"])
    assert head["ServerSideEncryption"] == "aws:kms"
