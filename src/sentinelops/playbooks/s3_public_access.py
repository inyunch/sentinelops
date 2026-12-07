"""Playbook: re-enable S3 Block Public Access on a bucket.

Safety properties (from docs/02-requirements.md):
- DRY_RUN (default true): record the planned change, change nothing.
- Allowlist (decision 8, docs/01-prfaq.md): a bucket is skipped, with evidence, only if it is
  tagged sentinelops:allow-public=true AND named in ALLOWLISTED_BUCKETS (comma-separated, set by
  Terraform). Neither alone is enough, so nobody can exempt a bucket with a tag.
- Evidence first: the before-state is written to the evidence bucket before any change.
- Evidence is encrypted with the CMK in EVIDENCE_KMS_KEY_ID. With DRY_RUN=false the playbook refuses
  to run without it (issue #2); a dry run may fall back to the bucket's default encryption.
- Provenance (issue #2): acts only on the event its EventBridge rule delivers (source aws.s3,
  eventName DeleteBucketPublicAccessBlock) from EXPECTED_ACCOUNT_ID; anything else is rejected.
- Rejections (bad provenance, malformed event, missing id or config) raise ValueError and print one
  CloudWatch Embedded Metric Format line: metric SentinelOps/Playbooks RejectedEvents (issue #2).
- Idempotent: one evidence object per (bucket, event id), tagged sentinelops:status=done only after the
  action succeeds. A repeat of a done event is a no-op; a repeat of an unfinished one resumes it.
"""
from __future__ import annotations

import json
import os
from datetime import UTC, datetime

import boto3
from botocore.exceptions import ClientError

ALLOW_TAG = ("sentinelops:allow-public", "true")
DONE_TAG = "sentinelops:status"
EXPECTED_SOURCE = "aws.s3"
EXPECTED_EVENT_NAMES = {"DeleteBucketPublicAccessBlock"}  # detections/s3-block-public-access-removed
FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _check_provenance(event: dict) -> None:
    expected_account = os.environ.get("EXPECTED_ACCOUNT_ID")
    if not expected_account:
        raise ValueError("EXPECTED_ACCOUNT_ID is not set; refusing to act")
    detail = event.get("detail")
    name = detail.get("eventName") if isinstance(detail, dict) else None
    if event.get("source") != EXPECTED_SOURCE or name not in EXPECTED_EVENT_NAMES:
        raise ValueError(f"provenance: unexpected source/eventName {event.get('source')!r}/{name!r}")
    if event.get("account") != expected_account:
        raise ValueError(f"provenance: event from account {event.get('account')!r}, expected {expected_account}")


def _bucket_from_event(event: dict) -> str:
    detail = event.get("detail")
    rp = detail.get("requestParameters") if isinstance(detail, dict) else None
    if not isinstance(rp, dict):
        raise ValueError("malformed event: detail.requestParameters is not an object")
    name = rp.get("bucketName")
    if not name:
        raise ValueError("event has no detail.requestParameters.bucketName")
    return name


def _current_block(s3, bucket: str) -> dict | None:
    try:
        return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return None
        raise


def _tags(s3, bucket: str) -> dict:
    try:
        return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchTagSet":
            return {}
        raise


def _allowlist() -> set[str]:
    return {b.strip() for b in os.environ.get("ALLOWLISTED_BUCKETS", "").split(",") if b.strip()}


def _log_rejection(event, reason: str) -> None:
    """One EMF log line: CloudWatch turns it into the RejectedEvents metric, no PutMetricData permission."""
    print(json.dumps({
        "_aws": {
            "Timestamp": int(datetime.now(UTC).timestamp() * 1000),
            "CloudWatchMetrics": [{"Namespace": "SentinelOps/Playbooks", "Dimensions": [["Playbook"]],
                                   "Metrics": [{"Name": "RejectedEvents", "Unit": "Count"}]}],
        },
        "Playbook": "s3-public-access",
        "RejectedEvents": 1,
        "event_id": event.get("id") if isinstance(event, dict) else None,
        "reason": reason,
    }))


def handler(event: dict, context=None, s3=None) -> dict:
    try:
        if not isinstance(event, dict):
            raise ValueError("malformed event: not an object")
        return _handle(event, s3)
    except ValueError as e:
        _log_rejection(event, str(e))
        raise


def _handle(event: dict, s3) -> dict:
    s3 = s3 or boto3.client("s3")
    evidence_bucket = os.environ["EVIDENCE_BUCKET"]
    dry_run = os.environ.get("DRY_RUN", "true").lower() != "false"
    if not dry_run and not os.environ.get("EVIDENCE_KMS_KEY_ID"):
        raise ValueError("EVIDENCE_KMS_KEY_ID is not set; refusing to act without the evidence CMK")
    _check_provenance(event)
    bucket = _bucket_from_event(event)
    event_id = event.get("id")
    if not event_id:
        raise ValueError("event has no id; refusing to act without an idempotency key")
    key = f"evidence/s3-public-access/{bucket}/{event_id}.json"

    try:
        s3.head_object(Bucket=evidence_bucket, Key=key)
        if _is_done(s3, evidence_bucket, key):
            return {"bucket": bucket, "action": "already-handled", "evidence": key}
        # Evidence exists but the run did not finish (e.g. remediation failed): resume, keep the evidence.
        record = json.loads(s3.get_object(Bucket=evidence_bucket, Key=key)["Body"].read())
        return _finish(s3, evidence_bucket, key, bucket, record["action"])
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("404", "NoSuchKey", "NotFound"):
            raise

    before = _current_block(s3, bucket)
    tags = _tags(s3, bucket)
    if tags.get(ALLOW_TAG[0]) == ALLOW_TAG[1] and bucket in _allowlist():
        action = "skipped-allowlisted"
    elif before == FULL_BLOCK:
        action = "no-change-needed"
    else:
        action = "planned" if dry_run else "remediated"

    record = {
        "playbook": "s3-public-access",
        "event_id": event.get("id"),
        "bucket": bucket,
        "before": before,
        "tags": tags,
        "dry_run": dry_run,
        "action": action,
        "at": datetime.now(UTC).isoformat(),
    }
    kms_key = os.environ.get("EVIDENCE_KMS_KEY_ID")
    sse = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": kms_key} if kms_key else {}
    s3.put_object(Bucket=evidence_bucket, Key=key, Body=json.dumps(record, sort_keys=True).encode(), **sse)
    return _finish(s3, evidence_bucket, key, bucket, action)


def _finish(s3, evidence_bucket: str, key: str, bucket: str, action: str) -> dict:
    """Apply the recorded action, then mark the evidence done. Only a done record counts as handled."""
    if action == "remediated":
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=FULL_BLOCK)
    s3.put_object_tagging(Bucket=evidence_bucket, Key=key, Tagging={"TagSet": [{"Key": DONE_TAG, "Value": "done"}]})
    return {"bucket": bucket, "action": action, "evidence": key}


def _is_done(s3, evidence_bucket: str, key: str) -> bool:
    tags = s3.get_object_tagging(Bucket=evidence_bucket, Key=key)["TagSet"]
    return any(t["Key"] == DONE_TAG and t["Value"] == "done" for t in tags)
