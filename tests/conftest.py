"""Shared fixtures.

Two backends, no real AWS account in either:
- default: moto (in-process AWS mock, installed from PyPI)
- AWS Emulator: set AWS_ENDPOINT_URL (plus the emulator's AWS_CONFIG_FILE and
  AWS_SHARED_CREDENTIALS_FILE) in the same shell before `make test`.
"""
import os

import pytest


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    if os.environ.get("AWS_ENDPOINT_URL"):
        yield "emulator"
        return
    from moto import mock_aws

    for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        yield "moto"
