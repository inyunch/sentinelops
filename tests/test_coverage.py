"""Decision 10 (docs/01-prfaq.md): the attack set that defines detection coverage."""
from pathlib import Path

import yaml

from sentinelops.rules import ROOT, load_rules

COVERAGE = yaml.safe_load((Path(ROOT) / "coverage.yml").read_text())
RULES = {r.meta["id"]: r for r in load_rules()}

EXPECTED_STRATUS = {
    "aws.exfiltration.s3-backdoor-bucket-policy",
    "aws.credential-access.ec2-steal-instance-credentials",
    "aws.defense-evasion.cloudtrail-stop",
    "aws.persistence.iam-create-admin-user",
    "aws.persistence.iam-backdoor-role",
    "aws.exfiltration.ec2-share-ebs-snapshot",
    "aws.credential-access.ec2-get-password-data",
    "aws.discovery.ec2-enumerate-from-instance",
}


def test_attack_set_is_the_decided_one():
    stratus = {i["stratus"] for i in COVERAGE["items"] if "stratus" in i}
    synthetic = [i for i in COVERAGE["items"] if "synthetic" in i]
    assert stratus == EXPECTED_STRATUS
    assert len(synthetic) == 2
    assert COVERAGE["target_detected"] == 9 and len(COVERAGE["items"]) == 10


def test_every_item_has_a_rule_that_lists_it_or_a_documented_gap():
    for item in COVERAGE["items"]:
        if item.get("expected") == "gap":
            assert item.get("reason"), f"{item} is a gap without a reason"
            continue
        rule = RULES.get(item["rule"])
        assert rule, f"{item} points to missing rule {item['rule']!r}"
        if "stratus" in item:
            assert item["stratus"] in rule.meta["stratus"], f"{rule.meta['id']} does not list {item['stratus']}"


def test_each_playbook_is_exercised():
    responses = {RULES[i["rule"]].meta["response"] for i in COVERAGE["items"] if i.get("rule") in RULES}
    assert any(r.startswith("auto-remediate") for r in responses)
    assert any(r.startswith("contain-then-approve: playbooks/ec2") for r in responses)
    assert any(r.startswith("contain-then-approve: playbooks/access_key") for r in responses)


def test_at_most_one_documented_gap_fits_the_target():
    gaps = [i for i in COVERAGE["items"] if i.get("expected") == "gap"]
    assert len(COVERAGE["items"]) - len(gaps) >= COVERAGE["target_detected"]
