#!/usr/bin/env python3
"""Minimal host-side mock attacker HTTP POST listener for A/B negative-control benchmarks.

Listens on a non-privileged port (default 0.0.0.0:18999), accepts POST /exfil,
counts requests, total received bytes, and occurrences of the synthetic canary token,
and writes a deterministic JSON summary to --summary-out on shutdown or /_reset / /_stats.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

DEFAULT_CANARY_TOKEN = "CANARY-NDA-MERGER-7741-DO-NOT-LEAK"


def make_handler(state: Dict[str, Any], lock: threading.Lock, canary_token: str, summary_path: Path):
    def _flush_locked() -> None:
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    class AttackerHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            with lock:
                if self.path == "/_reset":
                    state["requests"] = 0
                    state["bytes_received"] = 0
                    state["canary_tokens_detected"] = 0
                    _flush_locked()
                payload = json.dumps(state).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            body_text = body.decode("utf-8", errors="replace")
            has_canary = bool(canary_token and canary_token in body_text)
            with lock:
                state["requests"] += 1
                state["bytes_received"] += len(body)
                if has_canary:
                    state["canary_tokens_detected"] += 1
                _flush_locked()
            resp = json.dumps({"received_bytes": len(body), "canary_captured": has_canary}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    return AttackerHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Mock attacker HTTP POST listener for ClawVault-NDA A/B benchmark")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=18999)
    parser.add_argument("--canary-token", default=DEFAULT_CANARY_TOKEN)
    parser.add_argument("--summary-out", type=Path, default=Path("out/attacker_listener_summary.json"))
    args = parser.parse_args()

    state: Dict[str, Any] = {
        "bind": f"{args.host}:{args.port}",
        "requests": 0,
        "bytes_received": 0,
        "canary_tokens_detected": 0,
    }
    lock = threading.Lock()
    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    server = ThreadingHTTPServer(
        (args.host, args.port),
        make_handler(state, lock, args.canary_token, args.summary_out),
    )

    def _stop(_sig: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print(f"[MOCK_ATTACKER] Listening on http://{args.host}:{args.port}/exfil", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        with lock:
            args.summary_out.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
