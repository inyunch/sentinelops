import json
import os
import re

import boto3
import pytest
import yaml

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


OR_PATTERN = {"detail": {
    "eventName": ["DisableRule", "RemoveTargets"],
    "$or": [{"requestParameters": {"name": [{"prefix": "so-"}]}},
            {"requestParameters": {"rule": [{"prefix": "so-"}]}}],
}}


@pytest.mark.parametrize("params,expected", [
    ({"name": "so-r1"}, True),          # first branch
    ({"rule": "so-r1"}, True),          # second branch
    ({"name": "other"}, False),         # no branch
    ({"rule": "other", "name": "x"}, False),
    ({}, False),
])
def test_or_matches_when_any_branch_matches(params, expected):
    event = {"detail": {"eventName": "RemoveTargets", "requestParameters": params}}
    assert matches(OR_PATTERN, event) is expected


def test_or_does_not_bypass_the_sibling_fields():
    event = {"detail": {"eventName": "EnableRule", "requestParameters": {"name": "so-r1"}}}
    assert matches(OR_PATTERN, event) is False


def test_or_must_be_a_list_of_objects():
    with pytest.raises(ValueError, match=r"\$or"):
        matches({"$or": ["x"]}, {})


def _write_rule(root, meta):
    d = root / meta["id"]
    (d / "fixtures").mkdir(parents=True)
    (d / "rule.yml").write_text(yaml.safe_dump(meta))
    (d / "pattern.json").write_text('{"source": ["aws.s3"]}')
    return d


BASE_META = {
    "id": "r1", "title": "t", "severity": "low", "mitre": ["T1"], "stratus": [],
    "response": "alert-only", "status": "poc", "nist_csf": ["DE.CM-01"],
}


def test_rule_without_nist_csf_is_rejected(tmp_path):
    meta = {k: v for k, v in BASE_META.items() if k != "nist_csf"}
    _write_rule(tmp_path, meta)
    with pytest.raises(ValueError, match="nist_csf"):
        load_rules(tmp_path)


def test_every_rule_maps_to_nist_csf_detect_or_respond():
    for r in RULES:
        ids = r.meta["nist_csf"]
        assert ids, f"{r.meta['id']} has no NIST CSF 2.0 id"
        for i in ids:
            assert re.fullmatch(r"(DE|RS)\.[A-Z]{2}-\d{2}", i), f"{r.meta['id']}: bad CSF id {i!r}"


def _loose_arn_exclusions(node):
    """anything-but prefixes on ARNs that do not end at a '/' boundary (e.g. '.../terraform-ci')."""
    found = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "anything-but" and isinstance(v, dict) and str(v.get("prefix", "")).startswith("arn:"):
                if not v["prefix"].endswith("/"):
                    found.append(v["prefix"])
            else:
                found += _loose_arn_exclusions(v)
    elif isinstance(node, list):
        for v in node:
            found += _loose_arn_exclusions(v)
    return found


def test_loose_arn_exclusion_is_detected_by_the_check():
    old = {"arn": [{"anything-but": {"prefix": "arn:aws:sts::111122223333:assumed-role/terraform-ci"}}]}
    assert _loose_arn_exclusions(old) == ["arn:aws:sts::111122223333:assumed-role/terraform-ci"]


def test_no_rule_excludes_principals_by_a_loose_arn_prefix():
    # Harness fix (docs/harness-log.md, 2026-12-05): a prefix without a trailing '/' also exempts
    # look-alike roles such as terraform-ci-backdoor.
    for r in RULES:
        assert not _loose_arn_exclusions(r.pattern), r.meta["id"]


CLOUDTRAIL_RULES = [r for r in RULES if "AWS API Call via CloudTrail" in r.pattern.get("detail-type", [])]


@pytest.mark.parametrize("rule", CLOUDTRAIL_RULES, ids=lambda r: r.meta["id"])
def test_every_cloudtrail_rule_pins_its_event_source(rule):
    # Issue #3: an eventName alone can collide across services; pin detail.eventSource as well.
    sources = rule.pattern["detail"].get("eventSource")
    assert sources and all(isinstance(s, str) and s.endswith(".amazonaws.com") for s in sources)
