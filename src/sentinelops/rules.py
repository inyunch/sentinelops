"""Load detection-as-code rules: detections/<id>/{rule.yml, pattern.json, fixtures/}."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REQUIRED = {"id", "title", "severity", "mitre", "stratus", "response", "status", "nist_csf"}
ROOT = Path(__file__).resolve().parents[2] / "detections"


@dataclass
class Rule:
    meta: dict
    pattern: dict
    positives: list[dict] = field(default_factory=list)
    negatives: list[dict] = field(default_factory=list)


def load_rules(root: Path = ROOT) -> list[Rule]:
    rules = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        meta = yaml.safe_load((d / "rule.yml").read_text())
        missing = REQUIRED - meta.keys()
        if missing:
            raise ValueError(f"{d.name}: rule.yml missing {sorted(missing)}")
        if meta["id"] != d.name:
            raise ValueError(f"{d.name}: id {meta['id']!r} must equal folder name")
        fx = d / "fixtures"
        rules.append(
            Rule(
                meta=meta,
                pattern=json.loads((d / "pattern.json").read_text()),
                positives=[json.loads(p.read_text()) for p in sorted(fx.glob("positive_*.json"))],
                negatives=[json.loads(p.read_text()) for p in sorted(fx.glob("negative_*.json"))],
            )
        )
    return rules
