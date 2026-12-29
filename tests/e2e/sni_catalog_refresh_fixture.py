"""Local CrUX-shaped catalog upstream for the hosted Lifecycle E2E.

The panel's catalog importer is pointed at this fixture through
``SNI_CATALOG_UPSTREAM_BASE_URL``, so the hosted run exercises the real
directory listing and snapshot download path against an authorized fixture
instead of third-party network access. The server answers the upstream path
layout the importer requests:

* ``GET /data/country/<cc>?ref=main`` -- the snapshot directory listing;
* ``GET /data/country/<cc>/<yyyymm>.csv.gz`` -- one gzip CSV (``origin,rank``).

Every requested path is recorded so the suite can prove the panel downloaded
from this fixture. Standard library only.
"""

from __future__ import annotations

import gzip
import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import List, Optional
from urllib.parse import urlsplit

# One country the seeded fixture does not own, so a panel refresh cannot replace
# the seeded snapshot the other country tests assert.
COUNTRY = "us"
HOSTNAME = "sni-catalog-refresh.sni-fixture.test"
ORIGIN = f"https://{HOSTNAME}"
BUCKET = 5000
# A structurally valid ordinary http origin: the importer skips and counts it.
SKIPPED_ORIGIN = "http://plain-http.sni-fixture.test"
BASE_URL_ENV = "E2E_SNI_CATALOG_BASE_URL"


class CatalogFixtureUnavailable(RuntimeError):
    """The hosted catalog refresh fixture is not configured or reachable."""


def snapshot_month(now: Optional[datetime] = None) -> str:
    """Return the current UTC YYYYMM snapshot name (fresh under SnapshotStale)."""
    moment = now or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y%m")


def base_url() -> str:
    """Return the fixture catalog base URL the panel was pointed at."""
    raw = os.environ.get(BASE_URL_ENV, "").strip()
    if not raw:
        raise CatalogFixtureUnavailable(
            f"{BASE_URL_ENV} is not set; the hosted workflow must export the fixture catalog base"
        )
    parsed = urlsplit(raw)
    if parsed.scheme != "http" or not parsed.hostname or parsed.port is None:
        raise CatalogFixtureUnavailable(
            f"{BASE_URL_ENV} is not an http host:port base URL: {raw!r}"
        )
    return raw.rstrip("/")


def source_prefix(country: str = COUNTRY) -> str:
    """Return the stored source_url prefix of a snapshot this fixture served."""
    return f"{base_url()}/data/country/{country}/"


def snapshot_url(snapshot: str, country: str = COUNTRY) -> str:
    """Return the exact source_url the panel records for one served snapshot."""
    return f"{source_prefix(country)}{snapshot}.csv.gz"


def csv_bytes() -> bytes:
    """Return one compressed country file with one eligible and one skipped row."""
    rows = ["origin,rank", f"{ORIGIN},{BUCKET}", f"{SKIPPED_ORIGIN},1000"]
    return gzip.compress(("\n".join(rows) + "\n").encode("utf-8"))


class CatalogFixtureServer:
    """Serve one controlled country snapshot over HTTP and record requests."""

    def __init__(self, snapshot: Optional[str] = None, country: str = COUNTRY) -> None:
        self.country = country
        self.snapshot = snapshot or snapshot_month()
        self._paths: List[str] = []
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def requests(self) -> List[str]:
        """Return every request path this server answered, in arrival order."""
        with self._lock:
            return list(self._paths)

    def _record(self, path: str) -> None:
        with self._lock:
            self._paths.append(path)

    def start(self) -> "CatalogFixtureServer":
        """Bind the fixture port on every interface and serve until stopped."""
        port = urlsplit(base_url()).port
        assert port is not None, base_url()
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802 - http.server naming
                path = urlsplit(self.path).path
                fixture._record(path)
                directory = f"/data/country/{fixture.country}"
                snapshot_path = f"{directory}/{fixture.snapshot}.csv.gz"
                if path == directory:
                    body = json.dumps([{"name": f"{fixture.snapshot}.csv.gz", "size": 128}]).encode(
                        "utf-8"
                    )
                    content_type = "application/json"
                elif path == snapshot_path:
                    body = csv_bytes()
                    content_type = "application/gzip"
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        """Stop serving and release the bound port."""
        server, thread = self._server, self._thread
        self._server, self._thread = None, None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)
