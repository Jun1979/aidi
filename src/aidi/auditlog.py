"""Append-only, hash-chained audit log (JSON Lines).

Each entry commits to the previous one, so editing or deleting history changes
every later hash. The head hash is pinned inside the signed manifest, which
makes silent rewrites detectable by anyone holding an older copy.

Limits: this is tamper-evident, not tamper-proof. The operator can still
rebuild the whole chain; the guarantee only bites when a verifier remembers a
previous head hash.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

from .canonical import canonicalize

GENESIS = "0" * 64


def _hash(entry_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize(entry_without_hash)).hexdigest()


def _read(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def append(
    path: str | Path, event: str, detail: dict[str, Any] | None = None, *, ts: str | None = None
) -> dict[str, Any]:
    path = Path(path)
    entries = _read(path)
    prev = entries[-1]["hash"] if entries else GENESIS
    stamp = ts or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    body = {"ts": stamp, "event": event, "detail": detail or {}, "prev_hash": prev}
    entry = {**body, "hash": _hash(body)}
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def verify(path: str | Path) -> dict[str, Any]:
    """Return {ok, entries, head_hash, error}."""
    entries = _read(Path(path))
    prev = GENESIS
    for i, entry in enumerate(entries):
        body = {k: entry.get(k) for k in ("ts", "event", "detail", "prev_hash")}
        if entry.get("prev_hash") != prev:
            return {"ok": False, "entries": len(entries), "head_hash": None,
                    "error": f"entry {i}: chain broken (prev_hash mismatch)"}
        if entry.get("hash") != _hash(body):
            return {"ok": False, "entries": len(entries), "head_hash": None,
                    "error": f"entry {i}: contents do not match hash"}
        prev = entry["hash"]
    return {"ok": True, "entries": len(entries), "head_hash": prev, "error": None}
