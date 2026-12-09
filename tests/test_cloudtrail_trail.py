"""Issue #5: CloudTrail-based rules need a trail with logging, or EventBridge never sees the events."""
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SANDBOX = REPO / "infra" / "envs" / "sandbox" / "main.tf"
MODULE = REPO / "infra" / "modules" / "cloudtrail" / "main.tf"
DETECTIONS = REPO / "detections"


def cloudtrail_rules() -> list[str]:
    out = []
    for p in sorted(DETECTIONS.glob("*/pattern.json")):
        dt = json.loads(p.read_text()).get("detail-type", [])
        if "AWS API Call via CloudTrail" in dt:
            out.append(p.parent.name)
    return out


def test_sandbox_with_cloudtrail_rules_has_a_trail():
    assert cloudtrail_rules(), "expected at least one CloudTrail-based detection"
    wired = r'module "cloudtrail"\s*\{[^}]*source\s*=\s*"\.\./\.\./modules/cloudtrail"'
    assert re.search(wired, SANDBOX.read_text(), re.S)


def test_trail_logs_read_and_write_management_events():
    tf = MODULE.read_text()
    assert re.search(r"enable_logging\s*=\s*true", tf)
    assert re.search(r'read_write_type\s*=\s*"All"', tf), "read-only rules (e.g. GetPasswordData) need read events"
    assert re.search(r"include_management_events\s*=\s*true", tf)
    assert re.search(r"include_global_service_events\s*=\s*true", tf), "IAM/STS calls arrive as global events"


def test_trail_bucket_is_private_encrypted_and_tls_only():
    tf = MODULE.read_text()
    for flag in ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"):
        assert re.search(rf"{flag}\s*=\s*true", tf), flag
    assert 'sse_algorithm     = "aws:kms"' in tf
    assert "aws:SecureTransport" in tf
    assert re.search(r"enable_log_file_validation\s*=\s*true", tf)
