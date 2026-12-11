#!/usr/bin/env python3
"""keyforge 可选 HTTP 外壳（浏览器访问用；桌面客户端请用 keyforge_gui.py）。

    python keyforge_web.py            # http://127.0.0.1:8765
    python keyforge_web.py --port 9000 --no-browser

业务逻辑全部在 keyforge/api.py，本文件只做 HTTP 适配。
仅绑定 127.0.0.1，不访问任何网络。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from keyforge import api  # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(ROOT, "keyforge_web.html")


class Handler(BaseHTTPRequestHandler):
    server_version = "keyforge-web"

    def log_message(self, fmt, *args):  # quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            raise ValueError("请求体不是合法 JSON")

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path in ("/", "/index.html"):
                with open(INDEX, "rb") as fh:
                    self._send(200, fh.read(), "text/html; charset=utf-8")
            elif u.path == "/api/info":
                self._json(api.info())
            elif u.path == "/api/demo":
                self._json(api.demo())
            elif u.path == "/api/job/status":
                jid = (q.get("id") or [None])[0]
                with api.LOCK:
                    job = api.JOBS.get(jid) if jid else api.CURRENT
                self._json({"job": job.snapshot() if job else None})
            elif u.path == "/api/job/found":
                jid = (q.get("id") or [None])[0]
                with api.LOCK:
                    job = api.JOBS.get(jid) if jid else api.CURRENT
                    results = list(job.results) if job else []
                self._send(200, api.results_text(results).encode("utf-8"),
                           "text/plain; charset=utf-8")
            elif u.path == "/api/estimate":
                self._json(api.estimate(int((q.get("bits") or ["64"])[0])))
            else:
                self._json({"error": "not found"}, 404)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": str(exc)}, 400)

    def do_POST(self):  # noqa: N802
        u = urlparse(self.path)
        try:
            p = self._body()
            if u.path == "/api/targets/parse":
                self._json(api.parse_targets_text(p.get("text", "")))
            elif u.path == "/api/job/start":
                self._json(api.start_job(p))
            elif u.path == "/api/job/stop":
                self._json(api.stop_job())
            elif u.path == "/api/derive":
                self._json(api.derive(p.get("key", "")))
            elif u.path == "/api/estimate":
                self._json(api.estimate(int(p.get("bits", 64))))
            else:
                self._json({"error": "not found"}, 404)
        except RuntimeError as exc:
            self._json({"error": str(exc)}, 409)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": str(exc)}, 400)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="keyforge-web", description="keyforge 本地可视化界面")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser")
    a = ap.parse_args(argv)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    url = f"http://{a.host}:{srv.server_address[1]}/"
    print(f"keyforge web UI  ->  {url}\n(Ctrl+C 停止)")
    if not a.no_browser:
        threading.Timer(0.4, lambda: __import__("webbrowser").open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        with api.LOCK:
            if api.CURRENT and api.CURRENT.status == "running":
                api.CURRENT.cancel.set()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
