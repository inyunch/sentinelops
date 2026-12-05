import json
import os

import boto3
import pytest

from sentinelops.pattern import matches
from sentinelops.rules import load_rules

RULES = load_rules()
CASES = [(r.meta["id"], r.pattern, e, True) for r in RULES for e in r.positives] + [
    (r.meta["id"], r.pattern, e, False) for r in RULES for e in r.negatives
]


def test_every_rule_has_positive_and_negative_fixtures():
    assert RULES, "no rules found"
    for r in RULES:
        assert r.positives, f"{r.meta['id']} has no positive fixture"
        assert r.negatives, f"{r.meta['id']} has no negative fixture"


@pytest.mark.parametrize("rule_id,pattern,event,expected", CASES, ids=lambda v: v if isinstance(v, str) else "")
def test_offline_matcher(rule_id, pattern, event, expected):
    assert matches(pattern, event) is expected


@pytest.mark.skipif(not os.environ.get("AWS_ENDPOINT_URL"), reason="needs AWS Emulator or real TestEventPattern")
@pytest.mark.parametrize("rule_id,pattern,event,expected", CASES, ids=lambda v: v if isinstance(v, str) else "")
def test_test_event_pattern_api_agrees(rule_id, pattern, event, expected):
    events = boto3.client("events")
    got = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))["Result"]
    assert got is expected


def test_unsupported_operator_fails_loudly():
    with pytest.raises(ValueError):
        matches({"detail": {"x": [{"cidr": "10.0.0.0/8"}]}}, {"detail": {"x": "10.1.1.1"}})


def test_missing_field_does_not_match_literal():
    assert matches({"detail": {"eventName": ["StopLogging"]}}, {"detail": {}}) is False
