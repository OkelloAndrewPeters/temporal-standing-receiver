"""
Shared helpers for every service: a logical clock, JSON over HTTP, and a tiny server.

Built-in Python only, so the frozen receiver needs nothing installed.
"""

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class LamportClock:
    """A logical clock. Every message carries one, so causal order can be rebuilt
    from the records instead of from wall-clock times."""

    def __init__(self):
        self._time = 0
        self._lock = threading.Lock()

    def tick(self, incoming=0):
        with self._lock:
            self._time = max(self._time, int(incoming or 0)) + 1
            return self._time


class DropResponse(Exception):
    """Raised inside a handler to close the connection without replying.
    Used only for the scripted lost-acknowledgement fault (ordering 8)."""


def checkpoint(harness_url, service, name, permit_id, lc=None):
    """A pause point the harness can use to inject a change. Without a harness
    (normal operation) it does nothing. The harness only holds the service here;
    it never sits on the commit path or decides anything."""
    if not harness_url:
        return {}
    return post(f"{harness_url}/checkpoint",
                {"service": service, "name": name, "permit_id": permit_id, "lc": lc}, timeout=120)


class ServiceError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body}")
        self.status, self.body = status, body


def post(url, payload, timeout=10):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise ServiceError(e.code, e.read().decode(errors="replace")) from None


def get(url, timeout=10):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise ServiceError(e.code, e.read().decode(errors="replace")) from None


def make_server(routes, host="127.0.0.1", port=0):
    """routes: {("POST", "/path"): fn(payload) -> dict, ("GET", "/path"): fn(query) -> dict}"""

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status, obj):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _dispatch(self, method, arg_fn):
            path = urllib.parse.urlparse(self.path).path
            fn = routes.get((method, path))
            if fn is None:
                return self._send(404, {"error": f"no route {method} {path}"})
            try:
                self._send(200, fn(arg_fn()))
            except DropResponse:
                self.close_connection = True
            except KeyError as e:
                self._send(404, {"error": f"unknown: {e}"})
            except ValueError as e:
                self._send(400, {"error": str(e)})

        def do_POST(self):
            def payload():
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n) or b"{}")
            self._dispatch("POST", payload)

        def do_GET(self):
            def query():
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                return {k: v[0] for k, v in q.items()}
            self._dispatch("GET", query)

        def log_message(self, *args):  # keep the console quiet
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def run_in_thread(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    host, port = server.server_address
    return f"http://{host}:{port}"