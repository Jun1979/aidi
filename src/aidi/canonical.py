"""AIDI canonical JSON: the exact bytes that get signed.

A deliberately small profile so that two independent implementations agree:
  * UTF-8, no insignificant whitespace
  * object keys sorted by Unicode code point
  * floats are rejected (use integers, e.g. prices in centavos)

This is not full RFC 8785 (JCS). It is the strict subset that avoids the
number-formatting and UTF-16 key-ordering edge cases.
"""
from __future__ import annotations

import json
from typing import Any


def _check(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise ValueError(
            f"float at {path}: signed payloads must use integers "
            "(e.g. prices in centavos), not floats"
        )
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise TypeError(f"non-string key at {path}")
            _check(value, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for i, value in enumerate(obj):
            _check(value, f"{path}[{i}]")
    elif obj is None or isinstance(obj, (str, int, bool)):
        return
    else:
        raise TypeError(f"unsupported type {type(obj).__name__} at {path}")


def canonicalize(obj: Any) -> bytes:
    _check(obj)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
