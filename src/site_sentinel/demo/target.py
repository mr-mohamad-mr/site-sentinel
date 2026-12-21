"""A deliberately weak web app for demos and end-to-end tests.

**Never expose this server to a network you do not control.** It has the misconfigurations
SiteSentinel looks for (missing headers, loose cookies, reflected CORS, exposed dot-files,
directory listings, a stack trace on errors, an open redirect, TRACE, outdated jQuery, ...).
Every "secret" in it is a labelled placeholder; nothing here is exploitable beyond being
reported, and it keeps no state.

It also serves the ownership proof for a fixed demo token so the Docker Compose stack can
verify it with the well-known-file method.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

if TYPE_CHECKING:
    from collections.abc import Callable

__all__ = ["DEMO_TOKEN", "DemoHandler", "make_server", "serve_in_thread"]

# Public, fixed and worthless: it only proves "this is the demo target", never a real site.
DEMO_TOKEN = "demo-token-0123456789abcdef0123456789abcdef"  # noqa: S105

_INDEX = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Weak Demo Shop</title>
<script src="/static/jquery-1.12.4.min.js"></script>
<script src="https://cdn.demo-thirdparty.invalid/widget.js"></script>
<script src="/static/app.js"></script>
</head><body>
<h1>Weak Demo Shop</h1>
<p>A deliberately insecure page for SiteSentinel demos.</p>
<img src="http://images.demo-thirdparty.invalid/banner.png" alt="banner">
<a href="/login?redirect=/account">Sign in</a>
<a href="/crash">Crash</a>
</body></html>
"""

_JQUERY = "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\nwindow.jQuery={};\n"
_APP_JS = "console.log('demo');\n//# sourceMappingURL=app.js.map\n"
_APP_MAP = (
    '{"version":3,"sources":["src/app.ts"],"names":[],"mappings":"AAAA",'
    '"sourcesContent":["// demo"]}'
)
_ENV = (
    "APP_ENV=demo\nDATABASE_URL=placeholder-not-a-real-secret\n"
    "SECRET_KEY=placeholder-not-a-real-secret\n"
)
_LISTING = (
    "<html><head><title>Index of {path}</title></head><body><h1>Index of {path}</h1>"
    '<ul><li><a href="demo.txt">demo.txt</a></li></ul></body></html>'
)
_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/srv/demo/app.py", line 12, in handler\n'
    "    raise RuntimeError('demo failure')\nRuntimeError: demo failure\n"
)


class DemoHandler(BaseHTTPRequestHandler):
    """Serves the weak demo site. ``token`` is the ownership proof it publishes."""

    server_version = "Apache/2.2.15 (CentOS)"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    token = DEMO_TOKEN

    def _send(
        self,
        status: int,
        body: str,
        content_type: str = "text/html; charset=utf-8",
        extra: dict[str, str] | None = None,
        *,
        head_only: bool = False,
    ) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/5.3.3")
        origin = self.headers.get("Origin")
        if origin:  # reflected CORS with credentials: intentionally wrong
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def _route(self, *, head_only: bool) -> None:  # noqa: C901
        parts = urlsplit(self.path)
        path = parts.path
        send: Callable[..., None] = lambda *a, **k: self._send(*a, head_only=head_only, **k)  # noqa: E731
        if path == "/":
            send(200, _INDEX, extra={"Set-Cookie": "sessionid=demo123; Path=/"})
        elif path == f"/.well-known/sitesentinel-{self.token}.txt":
            send(200, self.token, "text/plain")
        elif path == "/robots.txt":
            send(200, "User-agent: *\nDisallow: /admin/\n", "text/plain")
        elif path == "/static/jquery-1.12.4.min.js":
            send(200, _JQUERY, "application/javascript")
        elif path == "/static/app.js":
            send(200, _APP_JS, "application/javascript")
        elif path == "/static/app.js.map":
            send(200, _APP_MAP, "application/json")
        elif path in {"/static/", "/backup/"}:
            send(200, _LISTING.format(path=path))
        elif path == "/.env":
            send(200, _ENV, "text/plain")
        elif path == "/.git/HEAD":
            send(200, "ref: refs/heads/main\n", "text/plain")
        elif path == "/login":
            target = parse_qs(parts.query).get("redirect", ["/"])[0]
            send(302, "", extra={"Location": target})
        elif path == "/crash":
            send(500, f"<pre>{_TRACEBACK}</pre>")
        else:
            send(404, f"<pre>{_TRACEBACK}</pre>")

    def do_GET(self) -> None:
        self._route(head_only=False)

    def do_HEAD(self) -> None:
        self._route(head_only=True)

    def do_OPTIONS(self) -> None:
        self._send(200, "", extra={"Allow": "GET, HEAD, OPTIONS, TRACE, PUT, DELETE"})

    def do_TRACE(self) -> None:
        echoed = "".join(f"{k}: {v}\r\n" for k, v in self.headers.items())
        self._send(200, f"TRACE {self.path} HTTP/1.1\r\n{echoed}", "message/http")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Keep test and demo output quiet."""


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Create (but do not start) the demo server. ``port=0`` picks a free port."""
    return ThreadingHTTPServer((host, port), DemoHandler)


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread
