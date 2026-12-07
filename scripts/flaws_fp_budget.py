"""False-positive budget on real-world noise: every rule over the flaws.cloud CloudTrail logs.

Usage:  make fp-budget
   or:  PYTHONPATH=src python scripts/flaws_fp_budget.py [--data data] [--out docs/evidence/flaws-fp-budget.json]

Downloads https://summitroute.com/downloads/flaws_cloudtrail_logs.tar (~240 MB, released by
Scott Piper / Summit Route; no licence stated, so it is never committed: data/ is git-ignored),
then streams the 20 gzipped chunks one at a time through the offline matcher.
Samples omit accessKeyId and userIdentity details other than the ARN.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from datetime import date
from pathlib import Path

from sentinelops.fp_budget import iter_tar_records, scan
from sentinelops.rules import load_rules

URL = "https://summitroute.com/downloads/flaws_cloudtrail_logs.tar"
FLAWS_ACCOUNT = "811596193553"  # the account in the logs; patterns get it in place of the fixture account, as at deploy


def download(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    with urllib.request.urlopen(URL, timeout=60) as r, open(tmp, "wb") as f:
        while block := r.read(1 << 20):
            f.write(block)
    tmp.replace(dest)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=Path("data"))
    ap.add_argument("--out", type=Path, default=Path("docs/evidence/flaws-fp-budget.json"))
    ap.add_argument("--samples", type=int, default=10)
    args = ap.parse_args()

    tar = args.data / "flaws_cloudtrail_logs.tar"
    if not tar.exists():
        print(f"downloading {URL} -> {tar}", file=sys.stderr)
        download(tar)

    chunks: list[str] = []

    def records():
        for member, rec in iter_tar_records(tar):
            if not chunks or chunks[-1] != member:
                chunks.append(member)
                print(f"scanning {member}", file=sys.stderr, flush=True)
            yield rec

    result = scan(records(), load_rules(), sample_size=args.samples, account_id=FLAWS_ACCOUNT)
    report = {
        "source": URL,
        "sha256": sha256(tar),
        "run_date": date.today().isoformat(),
        "command": "make fp-budget",
        "account_id": FLAWS_ACCOUNT,
        "chunks_scanned": len(chunks),
        **result,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps({k: v["matches"] for k, v in result["rules"].items()}, indent=2))
    print(f"events_scanned={result['events_scanned']} chunks={len(chunks)} -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
