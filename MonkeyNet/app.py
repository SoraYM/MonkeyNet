from __future__ import annotations

import argparse
import json
import os
import signal
import threading
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core.detection import RULES, VISIBILITY
from core.engine import ScenarioError, simulate
from core.presets import ATTACKS, PRESETS, PROTOCOLS, ROLES, WEAKNESSES

ROOT = Path(__file__).resolve().parent
STATIC = {
    "/": ("web/index.html", "text/html; charset=utf-8"),
    "/app.js": ("web/app.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("web/styles.css", "text/css; charset=utf-8"),
}
MAX_BODY = 250_000


class Handler(BaseHTTPRequestHandler):
    def respond(self, value, status=200, head_only=False):
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.raw(payload, "application/json; charset=utf-8", status, head_only=head_only)

    def raw(self, payload, mime, status=200, head_only=False):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    def _serve_get(self, head_only=False):
        path = urllib.parse.urlsplit(self.path).path
        if path in STATIC:
            file, mime = STATIC[path]
            self.raw((ROOT / file).read_bytes(), mime, head_only=head_only)
        elif path == "/api/catalog":
            self.respond(
                {
                    "presets": PRESETS,
                    "attacks": ATTACKS,
                    "protocols": PROTOCOLS,
                    "roles": ROLES,
                    "weaknesses": WEAKNESSES,
                    "rules": RULES,
                    "visibility": VISIBILITY,
                },
                head_only=head_only,
            )
        elif path == "/api/health":
            self.respond({"ok": True, "version": "2.3"}, head_only=head_only)
        else:
            self.respond({"error": "Ruta desconocida"}, 404, head_only=head_only)

    def do_GET(self):
        self._serve_get(head_only=False)

    def do_HEAD(self):
        self._serve_get(head_only=True)

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if path != "/api/simulate":
            self.respond({"error": "Ruta desconocida"}, 404)
            return
        if self.headers.get("Content-Type", "").split(";", 1)[0].lower() != "application/json":
            self.respond({"error": "Se requiere application/json"}, 415)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                self.respond({"error": "Tamaño de escenario no permitido"}, 413)
                return
            body = json.loads(self.rfile.read(length))
            result = simulate(body)
        except (ValueError, ScenarioError, TypeError, UnicodeDecodeError) as exc:
            self.respond({"error": str(exc)}, 400)
            return
        self.respond(result)

    def log_message(self, format, *args):
        pass


def main():
    is_cloud = bool(os.environ.get("RENDER") or os.environ.get("PORT"))
    default_host = os.environ.get("HOST", "0.0.0.0" if is_cloud else "127.0.0.1")
    default_port = int(os.environ.get("PORT", "8765"))

    parser = argparse.ArgumentParser(description="MonkeyNet v2.3 - escenarios de red y detección")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}"
    print(f"MonkeyNet v2.3 en {url}", flush=True)

    def handle_sigterm(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_sigterm)

    if not args.no_browser and not is_cloud:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
