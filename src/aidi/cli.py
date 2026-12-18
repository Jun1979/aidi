"""aidi command line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import auditlog, probe
from .signing import fingerprint, generate_keypair, load_private_key, parse_revocation_list, sign_manifest, verify_manifest
from .validate import validate


def _load(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _dump(obj: dict, path: str) -> None:
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def cmd_validate(args: argparse.Namespace) -> int:
    errors, warnings = validate(_load(args.file), require_signature=not args.allow_unsigned)
    for w in warnings:
        print(f"warning: {w}")
    for e in errors:
        print(f"error: {e}")
    print("valid" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


def cmd_keygen(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    private_pem, public_raw = generate_keypair()
    key_path = out / "aidi-private.pem"
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(private_pem)
    print(f"private key: {key_path}  (keep secret; never commit it)")
    print(f"fingerprint: {fingerprint(public_raw)}")
    print("Publish the fingerprint at the location named in action_trust.domain_verification.")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    manifest = _load(args.file)
    head = None
    if args.audit:
        check = auditlog.verify(args.audit)
        if not check["ok"]:
            print(f"error: audit log invalid: {check['error']}")
            return 1
        head = {"head_hash": check["head_hash"], "entries": check["entries"]}
    key = load_private_key(Path(args.key).read_bytes())
    signed = sign_manifest(manifest, key, audit_head=head)
    errors, _ = validate(signed)
    if errors:
        for e in errors:
            print(f"error: {e}")
        return 1
    _dump(signed, args.output or args.file)
    print(f"signed {args.output or args.file} with {signed['action_trust']['signature']['key_id']}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest = _load(args.file)
    revoked = None
    if getattr(args, "revoked", None):
        try:
            revoked = parse_revocation_list(Path(args.revoked).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:  # fail closed: an unreadable list must not mean "nothing is revoked"
            print(f"error: cannot use revocation list: {exc}")
            return 1
    result = verify_manifest(manifest, expected_fingerprint=args.fingerprint, max_age_days=getattr(args, 'max_age_days', None), revoked_fingerprints=revoked)
    ok = result.ok
    for p in result.problems:
        print(f"error: {p}")
    for w in result.warnings:
        print(f"warning: {w}")
    if args.audit:
        check = auditlog.verify(args.audit)
        pinned = (manifest.get("action_trust") or {}).get("audit_log") or {}
        if not check["ok"]:
            print(f"error: audit log invalid: {check['error']}")
            ok = False
        elif pinned.get("head_hash") != check["head_hash"]:
            print("error: audit log head does not match the head pinned in the signed manifest")
            ok = False
        else:
            print(f"audit log ok ({check['entries']} entries, head matches manifest)")
    if ok:
        print(f"signature ok ({result.fingerprint}){'; key bound to domain' if result.bound_to_domain else ''}")
    return 0 if ok else 1


def cmd_audit(args: argparse.Namespace) -> int:
    if args.audit_cmd == "append":
        detail = json.loads(args.detail) if args.detail else {}
        entry = auditlog.append(args.log, args.event, detail)
        print(f"appended {entry['hash']}")
        return 0
    check = auditlog.verify(args.log)
    print("ok" if check["ok"] else f"error: {check['error']}", f"entries={check['entries']}", f"head={check['head_hash']}")
    return 0 if check["ok"] else 1


def cmd_probe(args: argparse.Namespace) -> int:
    if args.probe_cmd == "serve":
        probe.serve(args.manifest, args.log, args.host, args.port)
        return 0
    print(probe.render_report(probe.report(args.log)))
    return 0


def cmd_demo_server(args: argparse.Namespace) -> int:
    try:
        from .server import main as run_server
    except ImportError:
        print('error: install the server extra first: pip install "aidi[server]"')
        return 1
    run_server(args.transport)
    return 0


def cmd_demo_confirm(args: argparse.Namespace) -> int:
    from .shop import Shop, ShopError

    shop = Shop(os.environ.get("AIDI_SHOP_DB", "aidi-shop.sqlite3"))
    try:
        print(json.dumps(shop.confirm_order(args.order_id), indent=2))
        return 0
    except ShopError as exc:
        print(f"error: {exc}")
        return 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aidi", description="Verifiable business manifests for AI agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("validate", help="validate a manifest against the schema")
    s.add_argument("file")
    s.add_argument("--allow-unsigned", action="store_true")
    s.set_defaults(fn=cmd_validate)

    s = sub.add_parser("keygen", help="generate an Ed25519 signing key")
    s.add_argument("--out", default=".")
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("sign", help="sign a manifest (updates last_updated)")
    s.add_argument("file")
    s.add_argument("--key", required=True)
    s.add_argument("--audit", help="audit log to pin into the manifest")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=cmd_sign)

    s = sub.add_parser("verify", help="verify signature (and optionally key binding and audit log)")
    s.add_argument("file")
    s.add_argument("--fingerprint", help="fingerprint published by the domain owner")
    s.add_argument("--audit", help="audit log to check against the pinned head")
    s.add_argument("--max-age-days", type=int, help="reject a manifest whose last_updated is older than this many days (default: warn after 90)")
    s.add_argument("--revoked", help="file of revoked key fingerprints, one sha256:<hex> per line; refuse a manifest signed by any of them")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("audit", help="append to or verify a hash-chained audit log")
    a = s.add_subparsers(dest="audit_cmd", required=True)
    ap = a.add_parser("append")
    ap.add_argument("log")
    ap.add_argument("event")
    ap.add_argument("--detail", help="JSON object")
    av = a.add_parser("verify")
    av.add_argument("log")
    s.set_defaults(fn=cmd_audit)

    s = sub.add_parser("probe", help="measure whether agents actually use your manifest")
    pr = s.add_subparsers(dest="probe_cmd", required=True)
    ps = pr.add_parser("serve")
    ps.add_argument("manifest")
    ps.add_argument("--log", default="probe-log.jsonl")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=8080)
    prr = pr.add_parser("report")
    prr.add_argument("--log", default="probe-log.jsonl")
    s.set_defaults(fn=cmd_probe)

    s = sub.add_parser("demo-server", help="run the sample shop as an MCP server")
    s.add_argument("--transport", default="stdio", choices=["stdio", "sse", "streamable-http"])
    s.set_defaults(fn=cmd_demo_server)

    s = sub.add_parser("demo-confirm", help="human-only: confirm a pending demo order")
    s.add_argument("order_id")
    s.set_defaults(fn=cmd_demo_confirm)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
