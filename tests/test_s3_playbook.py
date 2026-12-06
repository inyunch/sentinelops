import json

import boto3
import pytest

from sentinelops.playbooks import s3_public_access as pb

EVIDENCE = "sentinelops-evidence-test"
TARGET = "demo-data"
ACCOUNT = "123456789012"  # moto's account; Terraform sets EXPECTED_ACCOUNT_ID to the real one


# Issue #2: the helper now builds the full EventBridge envelope the rule delivers (source, account,
# eventName), because the playbook checks provenance. Input shape only; no assertion changed.
def event(bucket=TARGET, eid="evt-1", **over):
    ev = {
        "id": eid, "source": "aws.s3", "detail-type": "AWS API Call via CloudTrail", "account": ACCOUNT,
        "detail": {"eventSource": "s3.amazonaws.com", "eventName": "DeleteBucketPublicAccessBlock",
                   "requestParameters": {"bucketName": bucket}},
    }
    ev.update(over)
    return ev


@pytest.fixture
def s3(aws, monkeypatch):
    c = boto3.client("s3")
    for b in (EVIDENCE, TARGET):
        c.create_bucket(Bucket=b)
    monkeypatch.setenv("EVIDENCE_BUCKET", EVIDENCE)
    monkeypatch.setenv("EXPECTED_ACCOUNT_ID", ACCOUNT)
    # Issue #2: acting requires the CMK, as in Terraform; tests that need it absent remove it.
    monkeypatch.setenv("EVIDENCE_KMS_KEY_ID", boto3.client("kms").create_key()["KeyMetadata"]["KeyId"])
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


ALLOW_TAG = {"Key": "sentinelops:allow-public", "Value": "true"}  # decision 8, docs/01-prfaq.md


def tag_allow(s3):
    s3.put_bucket_tagging(Bucket=TARGET, Tagging={"TagSet": [ALLOW_TAG]})


# Changed for decision 8 (docs/01-prfaq.md): the POC skipped a bucket on the tag alone;
# now the tag AND the Terraform-managed list (ALLOWLISTED_BUCKETS) are both required.
def test_allowlisted_bucket_is_skipped_with_evidence(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setenv("ALLOWLISTED_BUCKETS", f"other-bucket,{TARGET}")
    tag_allow(s3)
    out = pb.handler(event(), s3=s3)
    assert out["action"] == "skipped-allowlisted"
    assert no_block(s3)
    assert evidence(s3, out["evidence"])["action"] == "skipped-allowlisted"


def test_tag_alone_does_not_exempt_a_bucket(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.delenv("ALLOWLISTED_BUCKETS", raising=False)
    tag_allow(s3)
    out = pb.handler(event(), s3=s3)
    assert out["action"] == "remediated"
    assert not no_block(s3)


def test_list_alone_does_not_exempt_a_bucket(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setenv("ALLOWLISTED_BUCKETS", TARGET)
    out = pb.handler(event(), s3=s3)
    assert out["action"] == "remediated"


def test_old_poc_tag_no_longer_exempts(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setenv("ALLOWLISTED_BUCKETS", TARGET)
    s3.put_bucket_tagging(Bucket=TARGET, Tagging={"TagSet": [{"Key": "sentinelops:approved-public", "Value": "true"}]})
    assert pb.handler(event(), s3=s3)["action"] == "remediated"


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
        detail = {"eventSource": "s3.amazonaws.com", "eventName": "DeleteBucketPublicAccessBlock"}
        pb.handler(event(detail=detail), s3=s3)


def test_evidence_uses_cmk_when_configured(s3, monkeypatch):
    kms = boto3.client("kms")
    key_id = kms.create_key()["KeyMetadata"]["KeyId"]
    monkeypatch.setenv("EVIDENCE_KMS_KEY_ID", key_id)
    out = pb.handler(event(eid="evt-kms"), s3=s3)
    head = s3.head_object(Bucket=EVIDENCE, Key=out["evidence"])
    assert head["ServerSideEncryption"] == "aws:kms"


class FailOnceOnBlock:
    """Real (moto) S3 client whose first put_public_access_block call fails, like a throttle."""

    def __init__(self, client):
        self._c, self.failed = client, False

    def __getattr__(self, name):
        return getattr(self._c, name)

    def put_public_access_block(self, **kw):
        if not self.failed:
            self.failed = True
            raise RuntimeError("simulated throttle")
        return self._c.put_public_access_block(**kw)


def test_retry_after_failed_remediation_still_remediates(s3, monkeypatch):
    # Codex review finding: evidence written, remediation failed, retry said already-handled.
    monkeypatch.setenv("DRY_RUN", "false")
    flaky = FailOnceOnBlock(s3)
    with pytest.raises(RuntimeError):
        pb.handler(event(), s3=flaky)
    out = pb.handler(event(), s3=flaky)
    assert out["action"] == "remediated"
    assert s3.get_public_access_block(Bucket=TARGET)["PublicAccessBlockConfiguration"] == pb.FULL_BLOCK
    assert len(s3.list_objects_v2(Bucket=EVIDENCE)["Contents"]) == 1
    assert evidence(s3, out["evidence"])["before"] is None  # original before-state kept


def test_event_without_id_is_rejected(s3, monkeypatch):
    # Codex adversarial review: events without an id all shared the key "no-id" and suppressed each other.
    monkeypatch.setenv("DRY_RUN", "false")
    with pytest.raises(ValueError, match="id"):
        pb.handler({k: v for k, v in event().items() if k != "id"}, s3=s3)
    assert no_block(s3) and "Contents" not in s3.list_objects_v2(Bucket=EVIDENCE)


def nothing_changed(s3):
    return no_block(s3) and "Contents" not in s3.list_objects_v2(Bucket=EVIDENCE)


@pytest.mark.parametrize("bad", [
    {"source": "aws.ec2"},
    {"account": "999999999999"},
    {"detail": {"eventSource": "s3.amazonaws.com", "eventName": "PutBucketTagging",
                "requestParameters": {"bucketName": TARGET}}},
], ids=["wrong-source", "other-account", "wrong-event-name"])
def test_event_with_wrong_provenance_is_rejected(s3, monkeypatch, bad):
    # Issue #2: act only on the event the rule delivers, from the expected account.
    monkeypatch.setenv("DRY_RUN", "false")
    with pytest.raises(ValueError, match="provenance"):
        pb.handler(event(**bad), s3=s3)
    assert nothing_changed(s3)


def test_missing_expected_account_refuses_to_act(s3, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.delenv("EXPECTED_ACCOUNT_ID")
    with pytest.raises(ValueError, match="EXPECTED_ACCOUNT_ID"):
        pb.handler(event(), s3=s3)
    assert nothing_changed(s3)


def emf_lines(capsys):
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]


@pytest.mark.parametrize("detail", [
    "not-a-dict",
    {"eventSource": "s3.amazonaws.com", "eventName": "DeleteBucketPublicAccessBlock", "requestParameters": ["x"]},
], ids=["detail-string", "requestParameters-list"])
def test_malformed_event_is_an_observable_failure(s3, monkeypatch, capsys, detail):
    # Issue #2: a malformed event raised AttributeError; it must be a ValueError plus a log line and metric.
    monkeypatch.setenv("DRY_RUN", "false")
    with pytest.raises(ValueError):
        pb.handler(event(detail=detail), s3=s3)
    logs = emf_lines(capsys)
    assert logs and logs[-1]["RejectedEvents"] == 1
    assert logs[-1]["_aws"]["CloudWatchMetrics"][0]["Metrics"] == [{"Name": "RejectedEvents", "Unit": "Count"}]
    assert logs[-1]["event_id"] == "evt-1" and logs[-1]["reason"]
    assert nothing_changed(s3)


def test_provenance_rejection_is_also_logged_as_a_metric(s3, monkeypatch, capsys):
    monkeypatch.setenv("DRY_RUN", "false")
    with pytest.raises(ValueError):
        pb.handler(event(account="999999999999"), s3=s3)
    assert "provenance" in emf_lines(capsys)[-1]["reason"]


def test_acting_without_the_cmk_is_refused(s3, monkeypatch):
    # Issue #2: with DRY_RUN=false, no silent fallback to default encryption for evidence.
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.delenv("EVIDENCE_KMS_KEY_ID")
    with pytest.raises(ValueError, match="EVIDENCE_KMS_KEY_ID"):
        pb.handler(event(), s3=s3)
    assert nothing_changed(s3)


def test_dry_run_without_the_cmk_still_records_the_plan(s3, monkeypatch):
    monkeypatch.delenv("DRY_RUN", raising=False)
    monkeypatch.delenv("EVIDENCE_KMS_KEY_ID")
    assert pb.handler(event(), s3=s3)["action"] == "planned"
