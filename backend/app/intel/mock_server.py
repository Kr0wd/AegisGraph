"""A local stand-in for the URLhaus and AbuseIPDB APIs, for development and tests. SYNTHETIC: it serves the labelled
fixtures in app/intel/fixtures, says nothing about any real indicator, and binds to loopback only.

    python -m app.intel.mock_server [port]        # default 8099; then set AEGIS_INTEL_MOCK_URL=http://127.0.0.1:8099

Behaviour is chosen by the indicator, so every outcome can be reproduced from the UI or curl:
    URLhaus  (file hash starting dead -> listed; anything else not listed)
    URLhaus  (host or URL contains)   malware / evil -> listed;  ratelimit -> 429;  servererror -> 500;
                                      malformed -> unexpected body;  slow -> answers after 8 s (client times out)
    AbuseIPDB (last octet of the IP)  66 -> listed (score 87);  99 -> 429;  98 -> 500;  97 -> malformed;  96 -> slow
    anything else -> not listed. A missing key header answers 401 (like the real services).
"""

import http.client
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from app.intel.fetch import FetchError

FIXTURES = Path(__file__).parent / "fixtures"
SLOW_S = 8.0
_MAX_BODY = 256 * 1024


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _urlhaus(value: str) -> tuple[int, bytes]:
    v = value.lower()
    if v.startswith("dead"):  # a hash: listed
        return 200, _fixture("urlhaus_payload_listed.json")
    if "ratelimit" in v:
        return 429, b""
    if "servererror" in v:
        return 500, b""
    if "malformed" in v:
        return 200, b'{"query_status":"weird"}'
    if "slow" in v:
        time.sleep(SLOW_S)
    return 200, _fixture("urlhaus_url_listed.json" if "malware" in v or "evil" in v else "urlhaus_no_results.json")


def _abuseipdb(ip: str) -> tuple[int, bytes]:
    last = ip.rsplit(".", 1)[-1]
    match last:
        case "99":
            return 429, b""
        case "98":
            return 500, b""
        case "97":
            return 200, _fixture("abuseipdb_malformed.json")
        case "96":
            time.sleep(SLOW_S)
    return 200, _fixture("abuseipdb_listed.json" if last == "66" else "abuseipdb_clean.json")


class _Handler(BaseHTTPRequestHandler):
    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        if not self.headers.get("Auth-Key"):
            return self._reply(401, b"")
        if self.path in ("/v1/url/", "/v1/host/"):
            return self._reply(*_urlhaus((form.get("url") or form.get("host") or [""])[0]))
        if self.path == "/v1/payload/":
            return self._reply(*_urlhaus((form.get("md5_hash") or form.get("sha256_hash") or [""])[0]))
        self._reply(404, b"")

    def do_GET(self) -> None:
        url = urlparse(self.path)
        if not self.headers.get("Key"):
            return self._reply(401, b"")
        if url.path == "/api/v2/check":
            return self._reply(*_abuseipdb((parse_qs(url.query).get("ipAddress") or [""])[0]))
        self._reply(404, b"")

    def log_message(self, *_a) -> None:  # no request logging: indicators stay out of logs
        pass


def serve(port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    """Start on 127.0.0.1 in a daemon thread. Returns (server, base_url); call server.shutdown() to stop."""
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def mock_fetch(base_url: str, timeout: float = 5.0):
    """A fetch function (same contract as app.intel.fetch.fetch) that talks plain HTTP to the mock server instead of the
    allowlisted provider hosts. The URL is validated by Settings: loopback http only."""
    u = urlparse(base_url)

    def fetch(host, method, path, headers, body=None):
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                return resp.status, b""
            if "json" not in (resp.getheader("Content-Type") or "").lower():
                raise FetchError("bad_content_type")
            data = resp.read(_MAX_BODY + 1)
            if len(data) > _MAX_BODY:
                raise FetchError("too_large")
            return resp.status, data
        except TimeoutError:
            raise FetchError("timeout") from None
        except (OSError, http.client.HTTPException):
            raise FetchError("network_error") from None
        finally:
            conn.close()

    return fetch


if __name__ == "__main__":
    srv, url = serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8099)
    print(f"mock URLhaus/AbuseIPDB on {url}  (set AEGIS_INTEL_MOCK_URL={url}; Ctrl+C stops)", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
        print(json.dumps({"stopped": True}))
