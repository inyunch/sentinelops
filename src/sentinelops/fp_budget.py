"""False-positive budget: run every rule pattern over a large CloudTrail archive with low memory.

The flaws.cloud archive is a tar of gzipped files, each one JSON document {"Records": [...]} of
up to a few hundred MB. Records are decoded one at a time from a sliding text buffer, so memory
stays near one chunk plus one record.
"""
from __future__ import annotations

import gzip
import io
import json
import re
import tarfile
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

from sentinelops.cloudtrail import to_eventbridge
from sentinelops.pattern import matches
from sentinelops.rules import Rule

_DECODER = json.JSONDecoder()
FIXTURE_ACCOUNT = "111122223333"  # replaced with the real account id at deploy (infra/modules/detections)
_SAMPLE_FIELDS = ("eventTime", "eventSource", "eventName", "awsRegion", "sourceIPAddress",
                  "userAgent", "errorCode", "requestParameters")


def iter_records(text: io.TextIOBase, chunk_size: int = 1 << 20) -> Iterator[dict]:
    buf, pos, started = "", 0, False
    while True:
        chunk = text.read(chunk_size)
        buf = buf[pos:] + chunk
        pos = 0
        if not started:
            i = buf.find("[")
            if i < 0:
                if not chunk:
                    return
                continue
            pos, started = i + 1, True
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf) and buf[pos] == "]":
                return
            try:
                obj, end = _DECODER.raw_decode(buf, pos)
            except json.JSONDecodeError:
                break  # record continues in the next chunk
            yield obj
            pos = end
        if not chunk:
            if buf[pos:].strip():
                raise ValueError("truncated Records array")
            return


def iter_tar_records(tar_path: Path) -> Iterator[tuple[str, dict]]:
    with tarfile.open(tar_path, "r|") as tar:  # stream mode: one member at a time
        for member in tar:
            if not (member.isfile() and member.name.endswith(".json.gz")):
                continue
            raw = tar.extractfile(member)
            with gzip.open(raw, "rt", encoding="utf-8") as text:
                for rec in iter_records(text):
                    yield member.name, rec


_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _redact(value):
    if isinstance(value, str):
        return _EMAIL.sub("<email>", value)
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


def _sample(rec: dict) -> dict:
    out = {k: _redact(rec.get(k)) for k in _SAMPLE_FIELDS}
    out["principal"] = (rec.get("userIdentity") or {}).get("arn")
    return out


def scan(records: Iterable[dict], rules: list[Rule], sample_size: int = 10, account_id: str | None = None) -> dict:
    patterns = {r.meta["id"]: r.pattern for r in rules}
    if account_id:
        patterns = {k: json.loads(json.dumps(p).replace(FIXTURE_ACCOUNT, account_id)) for k, p in patterns.items()}
    stats = {r.meta["id"]: {"matches": 0, "by_event_name": Counter(), "by_principal": Counter(),
                            "by_error_code": Counter(), "samples": []} for r in rules}
    n = 0
    for rec in records:
        n += 1
        event = to_eventbridge(rec)
        for r in rules:
            if not matches(patterns[r.meta["id"]], event):
                continue
            s = stats[r.meta["id"]]
            s["matches"] += 1
            s["by_event_name"][rec.get("eventName")] += 1
            s["by_principal"][(rec.get("userIdentity") or {}).get("arn")] += 1
            s["by_error_code"][rec.get("errorCode") or "none"] += 1
            if len(s["samples"]) < sample_size:
                s["samples"].append(_sample(rec))
    for s in stats.values():
        for k in ("by_event_name", "by_principal", "by_error_code"):
            s[k] = dict(s[k].most_common(20))
    return {"events_scanned": n, "rules": stats}
