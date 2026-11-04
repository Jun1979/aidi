"""Schema + semantic validation for AIDI manifests."""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator


@lru_cache(maxsize=1)
def load_schema() -> dict[str, Any]:
    text = resources.files("aidi").joinpath("schema/aidi-0.1.schema.json").read_text(encoding="utf-8")
    return json.loads(text)


def validate(manifest: dict[str, Any], *, require_signature: bool = True) -> tuple[list[str], list[str]]:
    """Return (errors, warnings). Empty errors means the manifest is valid."""
    errors: list[str] = []
    warnings: list[str] = []

    validator = Draft202012Validator(load_schema())
    for err in sorted(validator.iter_errors(manifest), key=lambda e: list(map(str, e.path))):
        where = "/".join(str(p) for p in err.path) or "(root)"
        errors.append(f"{where}: {err.message}")

    trust = manifest.get("action_trust") if isinstance(manifest, dict) else None
    if require_signature and isinstance(trust, dict) and "signature" not in trust:
        errors.append("action_trust: signature is required (use --allow-unsigned for drafts)")

    if isinstance(manifest, dict):
        for layer, key in (("prompt_object", "records"), ("agentic_object", "actions")):
            items = (manifest.get(layer) or {}).get(key) or []
            seen: set[str] = set()
            for item in items:
                ident = item.get("id") if isinstance(item, dict) else None
                if ident in seen:
                    errors.append(f"{layer}: duplicate id {ident!r}")
                seen.add(ident)

        for action in (manifest.get("agentic_object") or {}).get("actions") or []:
            url = ((action.get("endpoint") or {}).get("url")) if isinstance(action, dict) else None
            if isinstance(url, str) and url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                warnings.append(f"action {action.get('id')!r}: endpoint is not https")

    return errors, warnings
