import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from aidi import probe

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "sample-shop.aidi.json"


def test_probe_records_fetches_and_reports(tmp_path):
    log = tmp_path / "probe.jsonl"
    server, _ = probe.serve_in_thread(EXAMPLE, log)
    port = server.server_address[1]
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}{probe.MANIFEST_PATH}", headers={"User-Agent": "TestAgent/1.0"})
        body = json.loads(urllib.request.urlopen(req).read())
        assert body["aidi"] == "0.1"
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/nope")
    finally:
        server.shutdown()
        server.server_close()
    rep = probe.report(log)
    assert rep["manifest_fetches"] == 1
    assert rep["fetching_user_agents"] == {"TestAgent/1.0": 1}
    assert "no agent has used an action" in probe.render_report(rep)


def test_probe_logs_no_ip_addresses(tmp_path):
    log = tmp_path / "probe.jsonl"
    server, _ = probe.serve_in_thread(EXAMPLE, log)
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{server.server_address[1]}{probe.MANIFEST_PATH}").read()
    finally:
        server.shutdown()
        server.server_close()
    assert "127.0.0.1" not in log.read_text()


def test_report_with_no_log_says_unproven(tmp_path):
    assert "unproven" in probe.render_report(probe.report(tmp_path / "missing.jsonl"))


def test_mcp_server_exposes_expected_tools_and_no_confirm_tool(tmp_path):
    pytest.importorskip("mcp")
    import asyncio

    from aidi.server import build_server
    from aidi.shop import Shop

    mcp = build_server(Shop(":memory:"), str(tmp_path / "p.jsonl"))
    names = {t.name for t in asyncio.run(mcp.list_tools())}
    assert names == {"search_products", "check_stock", "create_quote", "place_order"}
    assert not any("confirm" in n for n in names)
