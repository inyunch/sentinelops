"""False-positive budget scanner (scripts/flaws_fp_budget.py): streaming and counting logic."""
import gzip
import io
import json
import tarfile

from sentinelops.fp_budget import iter_records, iter_tar_records, scan
from sentinelops.rules import Rule

REC_A = {"eventSource": "s3.amazonaws.com", "eventName": "PutBucketAcl", "eventTime": "t1",
         "userIdentity": {"arn": "arn:aws:iam::1:user/a", "accessKeyId": "AKIAEXAMPLEEXAMPLE00"},
         "requestParameters": {"bucketName": "b", "text": "has } and ] and \" inside"}}
REC_B = {"eventSource": "ec2.amazonaws.com", "eventName": "DescribeInstances", "eventTime": "t2",
         "userIdentity": {"arn": "arn:aws:iam::1:user/b"}, "errorCode": "AccessDenied"}


def doc(*records):
    return json.dumps({"Records": list(records)}, indent=1)


def test_iter_records_streams_objects_across_chunk_boundaries():
    got = list(iter_records(io.StringIO(doc(REC_A, REC_B, REC_A)), chunk_size=7))
    assert got == [REC_A, REC_B, REC_A]


def test_iter_records_handles_an_empty_list():
    assert list(iter_records(io.StringIO('{"Records": []}'), chunk_size=3)) == []


def test_iter_tar_records_reads_each_gzipped_member_in_order(tmp_path):
    tar_path = tmp_path / "logs.tar"
    with tarfile.open(tar_path, "w") as tar:
        for name, recs in (("x/c00.json.gz", [REC_A]), ("x/c01.json.gz", [REC_B, REC_A])):
            data = gzip.compress(doc(*recs).encode())
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    got = list(iter_tar_records(tar_path))
    assert [(m, r["eventName"]) for m, r in got] == [
        ("x/c00.json.gz", "PutBucketAcl"), ("x/c01.json.gz", "DescribeInstances"), ("x/c01.json.gz", "PutBucketAcl")]


def rule(rid, pattern):
    return Rule(meta={"id": rid}, pattern=pattern)


def test_scan_counts_matches_per_rule_with_breakdowns_and_capped_samples():
    acl = rule("acl", {"source": ["aws.s3"], "detail": {"eventName": ["PutBucketAcl"]}})
    none = rule("none", {"source": ["aws.iam"]})
    out = scan([REC_A, REC_B, REC_A, REC_A], [acl, none], sample_size=2)
    assert out["events_scanned"] == 4
    assert out["rules"]["acl"]["matches"] == 3
    assert out["rules"]["acl"]["by_event_name"] == {"PutBucketAcl": 3}
    assert out["rules"]["acl"]["by_principal"] == {"arn:aws:iam::1:user/a": 3}
    assert out["rules"]["acl"]["by_error_code"] == {"none": 3}
    assert len(out["rules"]["acl"]["samples"]) == 2
    assert out["rules"]["none"]["matches"] == 0


def test_samples_never_carry_access_key_ids():
    acl = rule("acl", {"detail": {"eventName": ["PutBucketAcl"]}})
    sample = scan([REC_A], [acl], sample_size=1)["rules"]["acl"]["samples"][0]
    assert "AKIA" not in json.dumps(sample)
    assert sample["principal"] == "arn:aws:iam::1:user/a"
    assert sample["requestParameters"]["bucketName"] == "b"


def test_scan_substitutes_the_account_id_like_terraform_does():
    # Patterns use the fixture account 111122223333; Terraform replaces it with the real account id.
    own = rule("snap", {"detail": {"userId": [{"anything-but": ["111122223333"]}]}})
    recs = [{"eventSource": "ec2.amazonaws.com", "userId": "999"}, {"eventSource": "ec2.amazonaws.com", "userId": "5"}]
    assert scan(recs, [own], account_id="999")["rules"]["snap"]["matches"] == 1
    assert own.pattern == {"detail": {"userId": [{"anything-but": ["111122223333"]}]}}  # rule not mutated


def test_samples_redact_email_addresses():
    acl = rule("acl", {"detail": {"eventName": ["PutBucketAcl"]}})
    rec = {**REC_A, "requestParameters": {"description": "audit by someone@example.com", "n": 1}}
    sample = scan([rec], [acl], sample_size=1)["rules"]["acl"]["samples"][0]
    assert sample["requestParameters"] == {"description": "audit by <email>", "n": 1}
