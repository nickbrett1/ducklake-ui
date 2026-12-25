#!/usr/bin/env python3
"""
DuckLake read-only DuckDB UI server (ryzen; migrated from mac-studio 2026-12-25).

Brings up DuckDB's built-in UI (`ui` extension -- the same UI as `duckdb -ui`)
against the DuckLake catalog `microlake`, opened READ-ONLY, and serves it on
loopback. Exposure to the iPhone is done out-of-process by `tailscale serve`
(see REPORT.md), so this binds loopback only.

Why Python and not the `duckdb` CLI: the only `duckdb` CLI installed on this Mac
is v1.2.2, and DuckLake requires DuckDB >= 1.5.2. The venv has the 1.5.6 engine
plus the ducklake extension; the `ui` extension exposes `start_ui_server()`,
which is exactly what `duckdb -ui` calls. So the UI is started from Python.
"""
import os
import sys
import socket
import signal
import time
import atexit
import threading
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import duckdb

# Converged on the SQLite metadata backend (2026-10-02): same catalog file that
# Datasette serves at /catalog. The DuckDB-file catalog (microprice.ducklake) and its
# data/ dir are retired — see ../retired/README.md.
CATALOG = "/srv/appdata/ducklake/catalog/microprice.sqlite"
DATA_PATH = "/srv/appdata/ducklake/data-sqlite"
ALIAS = "microlake"
UI_PORT = int(os.environ.get("DUCKLAKE_UI_PORT", "8421"))
# Loopback origin the ui extension accepts. It enforces an exact same-origin
# allowlist on POST /ddb/* (Origin header) and GET /localToken (Referer header)
# and 401s anything else -- see REPORT.md section 8. The proxy below rewrites a
# remote origin (the Tailscale URL) to this loopback origin before forwarding.
LOOPBACK_ORIGIN = f"http://localhost:{UI_PORT}"

# Reverse proxy in front of the UI, for the Tailscale origin. Listens loopback
# only; `tailscale serve` fronts *this* port (8422), not the UI's 8421.
PROXY_PORT = int(os.environ.get("DUCKLAKE_UI_PROXY_PORT", "8422"))

# Hardening: because the proxy deliberately defeats the ui extension's
# same-origin (CSRF) guard, we require proof that the request came in through
# `tailscale serve` on an authenticated tailnet device. Tailscale Serve injects
# these for every request it proxies; a request that reaches the proxy some other
# way (or a tailnet device that is not authenticated) will not carry them.
#
# We gate on *presence* of the identity header -- we never log its value and we
# strip all Tailscale-* headers before forwarding upstream, so nothing about the
# identity is persisted by this process or the UI.
IDENTITY_HEADER = "Tailscale-User-Login"
# Any header the Serve identity layer injects; dropped before hitting the UI.
STRIPPED_HEADERS = ("tailscale-user-login", "tailscale-user-name",
                    "tailscale-user-profile-pic")


def log(msg: str) -> None:
    print(f"[ducklake-ui] {msg}", flush=True)


class _OriginProxyHandler(BaseHTTPRequestHandler):
    """Forward to the loopback UI server, rewriting Origin/Referer to loopback.

    The ui extension rejects (401) any request whose Origin (POST) / Referer
    (GET) is not exactly the loopback origin. Requests arriving via the Tailscale
    origin carry the tailnet host there instead, so we rewrite those two headers
    back to the loopback origin. Host is not checked by the extension.
    """

    protocol_version = "HTTP/1.1"
    server_version = "ducklake-ui-proxy/1.0"

    def log_message(self, fmt, *args):  # keep the default one-line access log
        log("proxy " + (fmt % args))

    def _handle(self):
        # Hardening: only requests that `tailscale serve` forwarded for an
        # authenticated tailnet device may pass. Serve injects the identity
        # header; anything reaching this loopback port directly will not have it.
        # We check presence only and never log the value.
        if not self.headers.get(IDENTITY_HEADER):
            log(f"reject {self.command} {self.path} -> 403 "
                f"(no {IDENTITY_HEADER} header; not via tailscale serve)")
            self.close_connection = True
            self.send_response_only(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b"403 forbidden: request did not arrive via "
                                 b"tailscale serve\n")
            return

        # Read the request body (the app only ever sends Content-Length bodies).
        body = None
        clen = self.headers.get("Content-Length")
        if clen is not None:
            try:
                n = int(clen)
            except ValueError:
                n = 0
            body = self.rfile.read(n) if n > 0 else b""

        headers = {k: v for k, v in self.headers.items()}
        # A proxy must re-assert the origin the extension trusts.
        headers["Host"] = f"localhost:{UI_PORT}"
        # Never forward the identity headers upstream; the UI has no use for them
        # and we do not want the login/pic persisted anywhere downstream.
        for h in list(headers):
            if h.lower() in STRIPPED_HEADERS:
                del headers[h]
        if "Origin" in headers:
            headers["Origin"] = LOOPBACK_ORIGIN
        if "Referer" in headers:
            parts = urlsplit(headers["Referer"])
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            headers["Referer"] = LOOPBACK_ORIGIN + path
        headers["Connection"] = "close"  # backend closes when the body ends
        headers.pop("Proxy-Connection", None)

        try:
            conn = http.client.HTTPConnection("::1", UI_PORT, timeout=3600)
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
        except Exception as e:  # backend down / not yet up
            log(f"proxy backend error: {e!r}")
            self.send_error(502, "Bad Gateway")
            return

        try:
            self.close_connection = True
            self.send_response_only(resp.status, resp.reason)
            chunked = (resp.getheader("Transfer-Encoding", "") or "").lower() == "chunked"
            for k, v in resp.getheaders():
                if k.lower() in ("transfer-encoding", "connection", "keep-alive"):
                    continue
                self.send_header(k, v)
            # If the backend framed with chunked, re-frame as "read until close":
            # valid, and it streams SSE without buffering.
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass  # client (e.g. EventSource) went away
        finally:
            try:
                conn.close()
            except Exception:
                pass

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _handle


class _OriginProxyServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True
    allow_reuse_address = True


def start_origin_proxy() -> None:
    """Serve the UI to the Tailscale origin by rewriting Origin/Referer."""
    server = _OriginProxyServer(("::1", PROXY_PORT), _OriginProxyHandler)
    t = threading.Thread(target=server.serve_forever, name="origin-proxy", daemon=True)
    t.start()
    log(f"origin proxy listening on [::1]:{PROXY_PORT} -> [::1]:{UI_PORT} "
        f"(rewrites Origin/Referer to {LOOPBACK_ORIGIN})")


def main() -> int:
    con = duckdb.connect()  # ephemeral in-memory session db; nothing durable
    log(f"duckdb {duckdb.__version__}")

    con.execute("INSTALL ducklake; LOAD ducklake;")
    # READ_ONLY attach: this is the guarantee. Writes to the catalog are rejected
    # by the engine, not merely by convention.
    con.execute(
        f"ATTACH 'ducklake:sqlite:{CATALOG}' AS {ALIAS} "
        f"(DATA_PATH '{DATA_PATH}', READ_ONLY);"
    )
    con.execute(f"USE {ALIAS};")  # so the UI's default catalog is the DuckLake catalog
    log("attached catalog READ_ONLY; tables: "
        + str(con.execute("SHOW TABLES").fetchall()))

    con.execute("INSTALL ui; LOAD ui;")
    con.execute(f"SET ui_local_port='{UI_PORT}';")
    log("start: " + str(con.execute("SELECT * FROM start_ui_server()").fetchall()))
    log("url:   " + str(con.execute("SELECT * FROM get_ui_url()").fetchall()))

    # Front the UI with the origin-rewriting proxy so the Tailscale origin works
    # (the ui extension itself only serves its own loopback origin).
    start_origin_proxy()

    stopping = {"v": False}

    def _stop(*_a):
        if stopping["v"]:
            return
        stopping["v"] = True
        try:
            con.execute("SELECT * FROM stop_ui_server()")
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    atexit.register(lambda: None)

    # Keep the process (and therefore the UI + the read-only attach) alive.
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    sys.exit(main())
