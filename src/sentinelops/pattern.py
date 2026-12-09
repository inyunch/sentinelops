"""Offline EventBridge pattern matcher (subset) used to unit-test detection rules.

Supported: exact values, prefix, suffix, anything-but (value or list), exists, numeric (=, <, <=, >, >=),
and "$or" (a list of sub-patterns, any of which must match the same object).
Unsupported operators raise ValueError so a rule cannot silently pass.
The authoritative check is AWS TestEventPattern; see tests/test_detections.py.
"""
from __future__ import annotations

from typing import Any

_MISSING = object()
_OPS = {"prefix", "suffix", "anything-but", "exists", "numeric"}


def matches(pattern: dict, event: dict) -> bool:
    for key, cond in pattern.items():
        if key == "$or":
            if not isinstance(cond, list) or not cond or not all(isinstance(c, dict) for c in cond):
                raise ValueError("$or must be a non-empty list of objects")
            if not any(matches(c, event) for c in cond):
                return False
            continue
        value = event.get(key, _MISSING) if isinstance(event, dict) else _MISSING
        if isinstance(cond, dict):
            # An object pattern matches an object, or any object inside an array.
            candidates = value if isinstance(value, list) else [value]
            if not any(isinstance(v, dict) and matches(cond, v) for v in candidates):
                return False
        elif isinstance(cond, list):
            if not _match_field(cond, value):
                return False
        else:
            raise ValueError(f"pattern value for {key!r} must be a list or object")
    return True


def _match_field(conds: list, value: Any) -> bool:
    values = value if isinstance(value, list) else [value]
    for c in conds:
        if isinstance(c, dict):
            if _match_op(c, value, values):
                return True
        elif value is not _MISSING and any(v == c for v in values):
            return True
    return False


def _match_op(op: dict, raw: Any, values: list) -> bool:
    (name, arg), = op.items()
    if name not in _OPS:
        raise ValueError(f"unsupported operator {name!r}")
    if name == "exists":
        return (raw is not _MISSING) == bool(arg)
    if raw is _MISSING:
        return False
    if name == "prefix":
        return any(isinstance(v, str) and v.startswith(arg) for v in values)
    if name == "suffix":
        return any(isinstance(v, str) and v.endswith(arg) for v in values)
    if name == "anything-but":
        if isinstance(arg, dict):
            (inner, s), = arg.items()
            if inner == "prefix":
                return all(not (isinstance(v, str) and v.startswith(s)) for v in values)
            if inner == "suffix":
                return all(not (isinstance(v, str) and v.endswith(s)) for v in values)
            raise ValueError(f"anything-but with {inner!r} is not supported offline")
        banned = arg if isinstance(arg, list) else [arg]
        return all(v not in banned for v in values)
    if name == "numeric":
        return any(_numeric(arg, v) for v in values if isinstance(v, (int, float)))
    return False


def _numeric(spec: list, v: float) -> bool:
    ok = True
    for i in range(0, len(spec), 2):
        opr, n = spec[i], spec[i + 1]
        ok &= {"=": v == n, "<": v < n, "<=": v <= n, ">": v > n, ">=": v >= n}[opr]
    return ok
