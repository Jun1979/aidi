"""Agent-usage probe.

The honest question for any agent-facing standard is: does any agent actually
read it and use it? This module serves a manifest at /.well-known/aidi.json,
records who fetched it and which actions were invoked, and summarizes the
evidence. It logs user agents and paths only: no IP addresses, no bodies.
"""
from __future__ import annotations

import datetime as dt
import json
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MANIFEST_PATH = "/.well-known/aidi.json"


def log_event(log_path: str | Path, kind: str, **fields: Any) -> None:
    record = {
        "ts": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "kind": kind,
        **fields,
    }
    with Path(log_path).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def make_server(manifest_file: str | Path, log_path: str | Path, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    body = Path(manifest_file).read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
            status = 200 if self.path.split("?")[0] == MANIFEST_PATH else 404
            log_event(
                log_path,
                "http",
                path=self.path.split("?")[0][:200],
                status=status,
                user_agent=(self.headers.get("User-Agent") or "")[:200],
            )
            if status == 200:
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.aeoph.aidi+json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args: Any) -> None:  # silence default stderr logging
            return

    return ThreadingHTTPServer((host, port), Handler)


def serve(manifest_file: str | Path, log_path: str | Path, host: str = "127.0.0.1", port: int = 8080) -> None:
    server = make_server(manifest_file, log_path, host, port)
    print(f"Serving {manifest_file} at http://{host}:{server.server_address[1]}{MANIFEST_PATH}")
    print(f"Logging to {log_path}. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def serve_in_thread(manifest_file: str | Path, log_path: str | Path) -> tuple[ThreadingHTTPServer, threading.Thread]:
    server = make_server(manifest_file, log_path, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def report(log_path: str | Path) -> dict[str, Any]:
    path = Path(log_path)
    events = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()] if path.exists() else []
    fetches = [e for e in events if e["kind"] == "http" and e.get("path") == MANIFEST_PATH and e.get("status") == 200]
    calls = [e for e in events if e["kind"] == "action"]
    return {
        "manifest_fetches": len(fetches),
        "fetching_user_agents": dict(Counter(e.get("user_agent", "") for e in fetches)),
        "action_calls": len(calls),
        "actions_by_name": dict(Counter(e.get("action", "") for e in calls)),
        "first_event": events[0]["ts"] if events else None,
        "last_event": events[-1]["ts"] if events else None,
    }


def render_report(rep: dict[str, Any]) -> str:
    lines = [
        f"Manifest fetched: {rep['manifest_fetches']} time(s)",
        f"Actions invoked:  {rep['action_calls']} time(s)",
    ]
    for ua, n in rep["fetching_user_agents"].items():
        lines.append(f"  fetched by: {ua or '(no user agent)'}  x{n}")
    for name, n in rep["actions_by_name"].items():
        lines.append(f"  action: {name}  x{n}")
    if rep["manifest_fetches"] == 0:
        lines.append("Verdict: no agent has read the manifest. Treat the standard as unproven.")
    elif rep["action_calls"] == 0:
        lines.append("Verdict: the manifest is being read, but no agent has used an action yet.")
    else:
        lines.append("Verdict: at least one agent read the manifest and invoked an action.")
    return "\n".join(lines)
