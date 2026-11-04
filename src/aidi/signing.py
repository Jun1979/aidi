"""Ed25519 signing and verification of AIDI manifests.

What a valid signature proves: the manifest bytes are unchanged since the
holder of a specific private key signed them.

What it does NOT prove: that the key belongs to the domain, or that the claims
are true. Binding a key to a domain is done by publishing its fingerprint at
the location named in `action_trust.domain_verification` and checking it with
`expected_fingerprint`. Without that check, `bound_to_domain` stays False.
"""
from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonicalize


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def fingerprint(public_raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_raw).hexdigest()


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (private_pem, public_raw_32_bytes)."""
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private_pem, public_raw


def load_private_key(pem: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 private key")
    return key


def _payload(manifest: dict[str, Any]) -> bytes:
    body = copy.deepcopy(manifest)
    trust = body.get("action_trust")
    if isinstance(trust, dict):
        trust.pop("signature", None)
    return canonicalize(body)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sign_manifest(
    manifest: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    now: str | None = None,
    audit_head: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a signed copy. Updates `last_updated`; optionally pins the audit-log head."""
    signed = copy.deepcopy(manifest)
    trust = signed.setdefault("action_trust", {})
    trust["last_updated"] = now or _utc_now()
    if audit_head is not None:
        log = trust.setdefault("audit_log", {})
        log["head_hash"] = audit_head["head_hash"]
        log["entries"] = audit_head["entries"]
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    trust["signature"] = {
        "alg": "ed25519",
        "key_id": fingerprint(public_raw),
        "public_key": _b64(public_raw),
        "value": "",
    }
    trust["signature"]["value"] = _b64(private_key.sign(_payload(signed)))
    return signed


@dataclass
class VerifyResult:
    ok: bool
    fingerprint: str | None = None
    bound_to_domain: bool = False
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def verify_manifest(
    manifest: dict[str, Any], *, expected_fingerprint: str | None = None
) -> VerifyResult:
    result = VerifyResult(ok=False)
    sig = (manifest.get("action_trust") or {}).get("signature")
    if not isinstance(sig, dict):
        result.problems.append("no signature present")
        return result
    if sig.get("alg") != "ed25519":
        result.problems.append(f"unsupported algorithm: {sig.get('alg')!r}")
        return result
    try:
        public_raw = base64.b64decode(sig["public_key"], validate=True)
        value = base64.b64decode(sig["value"], validate=True)
        public = Ed25519PublicKey.from_public_bytes(public_raw)
    except Exception as exc:  # malformed encoding or key
        result.problems.append(f"malformed signature block: {exc}")
        return result

    result.fingerprint = fingerprint(public_raw)
    if sig.get("key_id") != result.fingerprint:
        result.problems.append("key_id does not match the embedded public key")
        return result
    try:
        public.verify(value, _payload(manifest))
    except InvalidSignature:
        result.problems.append("signature does not match manifest contents (tampered or re-edited)")
        return result
    except ValueError as exc:
        result.problems.append(str(exc))
        return result

    result.ok = True
    if expected_fingerprint is None:
        result.warnings.append(
            "signature is valid, but the key is not bound to the domain: "
            "pass the fingerprint published by the domain owner to check that"
        )
    elif expected_fingerprint == result.fingerprint:
        result.bound_to_domain = True
    else:
        result.ok = False
        result.problems.append(
            f"key fingerprint {result.fingerprint} != expected {expected_fingerprint}"
        )
    return result
