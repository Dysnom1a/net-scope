"""HTTP API and Dashboard server for net-scope."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .engine import FactEngine
from .scope_loader import DEFAULT_SCOPE_PATH

STATIC_DIR = Path(__file__).parent / "static"

STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json; charset=utf-8"),
    "/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/icon-maskable-512.png": ("icon-maskable-512.png", "image/png"),
}


def make_handler(engine: FactEngine):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Concise server logging
            print(f"[net-scope] {self.address_string()} {format % args}", flush=True)

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _send_file(self, path: Path, content_type: str) -> None:
            if not path.exists():
                self.send_error(HTTPStatus.NOT_FOUND, "Not found")
                return
            data = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path in STATIC_FILES:
                filename, content_type = STATIC_FILES[path]
                self._send_file(STATIC_DIR / filename, content_type)
                return

            if path == "/api/health":
                snap = engine.get_snapshot()
                self._send_json({"ok": True, "meta": snap["meta"], "summary": snap["summary"]})
                return

            if path == "/api/snapshot":
                self._send_json(engine.get_snapshot())
                return

            if path == "/api/topology":
                snap = engine.get_snapshot()
                self._send_json({"meta": snap["meta"], "topology": snap["topology"]})
                return

            if path == "/api/scope":
                snap = engine.get_snapshot()
                self._send_json({"meta": snap["meta"], "scope": snap["scope"], "drifts": snap["drifts"]})
                return

            if path == "/api/facts":
                snap = engine.get_snapshot()
                facts = snap["facts"]
                domain = (qs.get("domain") or [None])[0]
                status = (qs.get("status") or [None])[0]
                target = (qs.get("target") or [None])[0]
                if domain:
                    facts = [f for f in facts if f["domain"] == domain]
                if status:
                    facts = [f for f in facts if f["status"] == status]
                if target:
                    facts = [f for f in facts if f["target"] == target]
                self._send_json({"meta": snap["meta"], "count": len(facts), "facts": facts})
                return

            self.send_error(HTTPStatus.NOT_FOUND, "Not found")

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/probe":
                snap = engine.run_probe_cycle()
                self._send_json(snap)
                return
            if parsed.path == "/api/proxy/select":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    raw = self.rfile.read(length) if 0 < length <= 16384 else b"{}"
                    payload = json.loads(raw.decode("utf-8"))
                except Exception as exc:  # noqa: BLE001
                    self._send_json({"error": f"invalid json: {exc}"}, HTTPStatus.BAD_REQUEST)
                    return
                ok, result = engine.select_singbox_proxy(
                    name=str(payload.get("name") or ""),
                    group=str(payload.get("group") or "proxy"),
                )
                self._send_json(result, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return
            if parsed.path == "/api/proxy/delay":
                result = engine.test_singbox_delays()
                self._send_json(result)
                return
            if parsed.path == "/api/ingest":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 262144:
                        self._send_json({"error": "invalid content length"}, HTTPStatus.BAD_REQUEST)
                        return
                    raw = self.rfile.read(length)
                    payload = json.loads(raw.decode("utf-8"))
                except Exception as exc:  # noqa: BLE001
                    self._send_json({"error": f"invalid json: {exc}"}, HTTPStatus.BAD_REQUEST)
                    return
                ok, result = engine.ingest_observations(payload)
                self._send_json(result, HTTPStatus.OK if ok else HTTPStatus.FORBIDDEN)
                return
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="net-scope runtime topology SSOT server")
    parser.add_argument("--host", default=os.environ.get("NET_SCOPE_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NET_SCOPE_PORT", "8787")))
    parser.add_argument("--https-port", type=int, default=int(os.environ.get("NET_SCOPE_HTTPS_PORT", "0")))
    parser.add_argument("--ssl-cert", default=os.environ.get("NET_SCOPE_SSL_CERT", ""))
    parser.add_argument("--ssl-key", default=os.environ.get("NET_SCOPE_SSL_KEY", ""))
    parser.add_argument("--interval", type=int, default=int(os.environ.get("NET_SCOPE_INTERVAL", "21600")))
    parser.add_argument("--scope", default=os.environ.get("NET_SCOPE_FILE", str(DEFAULT_SCOPE_PATH)))
    parser.add_argument("--once", action="store_true", help="Run one probe cycle, print JSON to stdout, and exit")
    args = parser.parse_args()

    engine = FactEngine(scope_path=Path(args.scope), poll_interval=args.interval)
    if args.once:
        snap = engine.run_probe_cycle()
        print(json.dumps(snap, ensure_ascii=False, indent=2))
        return

    # Start background polling immediately (non-blocking startup so HTTP binds right away)
    print(f"[net-scope] Starting background prober against {args.scope} ...", flush=True)
    engine.start()

    handler_cls = make_handler(engine)
    server = ThreadingHTTPServer((args.host, args.port), handler_cls)
    print(f"[net-scope] Listening on http://{args.host}:{args.port} (poll every {args.interval}s)", flush=True)

    https_server: ThreadingHTTPServer | None = None
    if args.https_port > 0:
        cert_path = Path(args.ssl_cert)
        key_path = Path(args.ssl_key)
        if cert_path.is_file() and key_path.is_file():
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            https_server = ThreadingHTTPServer((args.host, args.https_port), handler_cls)
            https_server.socket = ssl_ctx.wrap_socket(https_server.socket, server_side=True)
            threading.Thread(target=https_server.serve_forever, daemon=True).start()
            print(f"[net-scope] Listening on https://{args.host}:{args.https_port}", flush=True)
        else:
            print(
                f"[net-scope] HTTPS skipped: cert/key not found ({cert_path}, {key_path})",
                flush=True,
            )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        server.server_close()
        if https_server is not None:
            https_server.shutdown()
            https_server.server_close()


if __name__ == "__main__":
    main()
