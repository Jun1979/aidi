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
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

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


STALE_WARN_DAYS = 90      # an older signed manifest still verifies, but the reader is told how old its facts are


def _parse_utc(text: Any) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except (ValueError, TypeError):
        return None


def _check_freshness(manifest: dict[str, Any], result: VerifyResult, now: dt.datetime | None, max_age_days: int | None) -> None:
    """A valid signature is also valid for an OLD copy: an agent could be shown last year's prices or a withdrawn manifest.
    `last_updated` is inside the signed bytes, so it cannot be changed without breaking the signature, and we can judge it."""
    stamp = (manifest.get("action_trust") or {}).get("last_updated")
    when = _parse_utc(stamp)
    if when is None:
        (result.problems if max_age_days is not None else result.warnings).append("no readable last_updated date: cannot tell how fresh the manifest is")
        return
    now = now or dt.datetime.now(dt.timezone.utc)
    age = (now - when).total_seconds() / 86400
    if age < -1:
        result.problems.append("last_updated is in the future (clock error, or a manifest dated to look fresh)")
    elif max_age_days is not None and age > max_age_days:
        result.problems.append(f"manifest is {int(age)} days old; the limit is {max_age_days}")
    elif age > STALE_WARN_DAYS:
        result.warnings.append(f"manifest was last updated {int(age)} days ago; its facts may be out of date")


_FINGERPRINT_RE = re.compile(r"sha256:[0-9a-f]{64}")


def parse_revocation_list(text: str) -> set[str]:
    """Parse a verifier-side list of revoked key fingerprints: one `sha256:<64 hex>` per line.

    Blank lines and `#` comments (whole-line or trailing) are ignored. A malformed line raises ValueError
    instead of being skipped: a typo must not quietly turn a revoked key back into a trusted one."""
    revoked: set[str] = set()
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if not _FINGERPRINT_RE.fullmatch(line):
            raise ValueError(f"revocation list line {number}: not a sha256:<64 hex> fingerprint")
        revoked.add(line)
    return revoked


def verify_manifest(
    manifest: dict[str, Any], *, expected_fingerprint: str | None = None,
    max_age_days: int | None = None, now: dt.datetime | None = None,
    revoked_fingerprints: Iterable[str] | None = None,
) -> VerifyResult:
    """`max_age_days`: reject a manifest older than this (default: only warn after 90 days). `now` is for tests.
    `revoked_fingerprints`: key fingerprints the verifier knows are compromised or retired; a manifest signed
    by one of them is refused even if the signature is valid and the key matches the domain's published fingerprint."""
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
    if revoked_fingerprints is not None and result.fingerprint in {r.lower() for r in revoked_fingerprints}:
        result.problems.append(f"signing key {result.fingerprint} is on the revocation list")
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
    _check_freshness(manifest, result, now, max_age_days)
    if result.problems:
        result.ok = False
        return result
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
