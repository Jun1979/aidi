import json

from aidi import auditlog


def test_chain_verifies_and_head_changes(tmp_path):
    log = tmp_path / "a.jsonl"
    h1 = auditlog.append(log, "one")["hash"]
    h2 = auditlog.append(log, "two", {"k": "v"})["hash"]
    result = auditlog.verify(log)
    assert result["ok"] and result["entries"] == 2 and result["head_hash"] == h2 != h1


def test_editing_history_is_detected(tmp_path):
    log = tmp_path / "a.jsonl"
    auditlog.append(log, "one", {"amount": 1})
    auditlog.append(log, "two")
    lines = log.read_text().splitlines()
    first = json.loads(lines[0])
    first["detail"]["amount"] = 999
    lines[0] = json.dumps(first, sort_keys=True)
    log.write_text("\n".join(lines) + "\n")
    assert not auditlog.verify(log)["ok"]


def test_deleting_an_entry_is_detected(tmp_path):
    log = tmp_path / "a.jsonl"
    for name in ("a", "b", "c"):
        auditlog.append(log, name)
    lines = log.read_text().splitlines()
    log.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert not auditlog.verify(log)["ok"]


def test_shipped_example_log_matches_manifest(signed_example):
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    result = auditlog.verify(root / "examples" / "sample-shop.audit.jsonl")
    assert result["ok"]
    assert signed_example["action_trust"]["audit_log"]["head_hash"] == result["head_hash"]
