"""Labeled attack replay: real CloudTrail records (Splunk attack_data) through the rule patterns."""
import json
from pathlib import Path

import pytest
import yaml

from sentinelops.cloudtrail import to_eventbridge
from sentinelops.pattern import matches
from sentinelops.rules import load_rules

REPO = Path(__file__).resolve().parents[1]
SPLUNK = Path(__file__).parent / "replay" / "splunk"
MANIFEST = yaml.safe_load((SPLUNK / "manifest.yml").read_text())["samples"]
RULES = {r.meta["id"]: r for r in load_rules()}


def record(sample):
    return json.loads((SPLUNK / sample["file"]).read_text())


def test_to_eventbridge_wraps_a_cloudtrail_record():
    rec = {"eventSource": "s3.amazonaws.com", "eventName": "PutBucketAcl", "eventID": "e1",
           "eventTime": "2021-01-12T14:03:17Z", "awsRegion": "eu-central-1", "recipientAccountId": "1"}
    ev = to_eventbridge(rec)
    assert ev["source"] == "aws.s3"
    assert ev["detail-type"] == "AWS API Call via CloudTrail"
    assert ev["detail"] == rec
    assert (ev["id"], ev["region"], ev["account"], ev["time"]) == ("e1", "eu-central-1", "1", rec["eventTime"])


def test_to_eventbridge_console_sign_in_and_service_events():
    assert to_eventbridge({"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin",
                           "eventType": "AwsConsoleSignIn"})["detail-type"] == "AWS Console Sign In via CloudTrail"
    assert to_eventbridge({"eventSource": "kms.amazonaws.com", "eventName": "RotateKey",
                           "eventType": "AwsServiceEvent"})["detail-type"] == "AWS Service Event via CloudTrail"


def test_every_sample_file_is_in_the_manifest_with_a_source():
    files = {p.name for p in SPLUNK.glob("*.json")}
    assert files == {s["file"] for s in MANIFEST}
    assert all(s["source"].startswith("datasets/attack_techniques/") for s in MANIFEST)
    assert all(s["rule"] in RULES for s in MANIFEST)


@pytest.mark.parametrize("sample", MANIFEST, ids=lambda s: s["file"])
def test_rule_fires_on_its_real_attack_sample(sample):
    assert matches(RULES[sample["rule"]].pattern, to_eventbridge(record(sample))) is sample["expected"]


@pytest.mark.parametrize("sample", [s for s in MANIFEST if s["expected"]], ids=lambda s: s["file"])
def test_read_only_attack_events_reach_the_rule(sample):
    # EventBridge delivers read-only CloudTrail events (Get*/Describe*/List*) only to rules in state
    # ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS. A pattern can match and still never fire.
    if record(sample).get("readOnly"):
        assert RULES[sample["rule"]].meta.get("readonly_events") is True, (
            f"{sample['rule']} must set readonly_events: true to receive {record(sample)['eventName']}"
        )


def test_terraform_sets_the_read_only_state_from_rule_metadata():
    tf = (REPO / "infra" / "modules" / "detections" / "main.tf").read_text()
    assert "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" in tf
    assert "readonly_events" in tf
