"""Wrap a raw CloudTrail record the way EventBridge delivers it, so rule patterns can be replayed
against real logs (Splunk attack_data, flaws.cloud) offline.

EventBridge sets `source` to "aws." plus the service prefix of eventSource, and `detail` to the
record itself. Read-only events reach a rule only in state ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS
(see rule.yml `readonly_events`); this function does not model delivery, only the event shape.
"""
from __future__ import annotations

_DETAIL_TYPES = {
    "AwsConsoleSignIn": "AWS Console Sign In via CloudTrail",
    "AwsServiceEvent": "AWS Service Event via CloudTrail",
}


def to_eventbridge(record: dict) -> dict:
    service = record.get("eventSource", "").split(".amazonaws.com")[0]
    return {
        "version": "0",
        "id": record.get("eventID", ""),
        "detail-type": _DETAIL_TYPES.get(record.get("eventType"), "AWS API Call via CloudTrail"),
        "source": f"aws.{service}",
        "account": record.get("recipientAccountId", ""),
        "time": record.get("eventTime", ""),
        "region": record.get("awsRegion", ""),
        "resources": [],
        "detail": record,
    }
