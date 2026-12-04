"""Threat-intel providers (PLAN-v2 phase 4). No test here makes a real network request: the guarded fetcher is
exercised over in-process socket pairs, providers over a fake fetch function, and socket.create_connection /
getaddrinfo are patched to fail loudly if anything tries the real network.

All provider responses below are SYNTHETIC fixtures shaped like the documented response formats
(urlhaus-api.abuse.ch, docs.abuseipdb.com). They are not real provider data and say nothing about any real
indicator; indicators use documentation names (example.com) or well-known public addresses that are never contacted.
"""

import json
import shutil
import socket
import ssl
import subprocess
import threading
import time
from hashlib import sha256

import pytest

import app.intel.abuseipdb as abuseipdb_module
import app.intel.fetch as fetch_module
import app.intel.urlhaus as urlhaus_module
from app.config import Settings
from app.ingest.submission import parse_submission
from app.intel import AbuseIPDB, URLhaus, build_providers, lookup_all
from app.intel.base import CACHE_MAX, clean_text
from app.intel.fetch import ALLOWED_HOSTS, FetchError, Net, fetch
from app.security import RateLimiter

KEY = "KEYSENTINEL0123456789"
PUBLIC_IP = "93.184.216.34"  # a public address: only ever used as a pretend resolution result
URLHAUS = "urlhaus-api.abuse.ch"
ABUSEIPDB = "api.abuseipdb.com"


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a test tried to use the real network")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


# =========================================================== the guarded fetcher (over socket pairs)
def read_request(sock) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf:
        data = sock.recv(4096)
        if not data:
            break
        buf += data
    head, _, body = buf.partition(b"\r\n\r\n")
    for line in head.split(b"\r\n"):  # a real server reads the whole request before answering
        if line.lower().startswith(b"content-length:"):
            for _ in range(int(line.split(b":")[1]) - len(body)):
                if not (more := sock.recv(1)):
                    break
                buf += more
    return buf


def ok(body: bytes, content_type="application/json", extra="") -> bytes:
    return (f"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}\r\n{extra}"
            "Connection: close\r\n\r\n").encode() + body


class Rig:
    """A fake network: resolution results, a server behaviour per connection, and a record of what happened."""

    def __init__(self, behaviour, resolve=lambda h, p: [PUBLIC_IP], peer=None):
        self.behaviour, self.connected, self.requests, self.resolutions = behaviour, [], [], 0

        def do_resolve(host, port):
            self.resolutions += 1
            return resolve(host, port)

        def connect(ip, port, timeout):
            self.connected.append(ip)
            client, server = socket.socketpair()
            client.settimeout(timeout)

            def serve():
                try:
                    self.requests.append(read_request(server))
                    self.behaviour(server)
                except OSError:
                    pass
                finally:
                    server.close()

            threading.Thread(target=serve, daemon=True).start()
            return client

        self.net = Net(resolve=do_resolve, connect=connect, wrap=lambda s, h: s,
                       peer=peer or (lambda s: self.connected[-1]))

    def get(self, host=ABUSEIPDB, path="/api/v2/check?ipAddress=8.8.8.8", **kw):
        return fetch(host, "GET", path, {"Key": KEY, "Accept": "application/json"}, net=self.net, **kw)


def test_post_bodies_are_sent_with_a_content_length():
    rig = Rig(lambda s: s.sendall(ok(b"{}")))
    fetch(URLHAUS, "POST", "/v1/host/", {"Auth-Key": KEY, "Content-Type": "application/x-www-form-urlencoded"},
          b"host=example.com", net=rig.net)
    assert rig.requests[0].startswith(b"POST /v1/host/ HTTP/1.1") and b"Content-Length: 16" in rig.requests[0]


def test_fetch_returns_body_and_connects_to_the_validated_ip_with_the_original_host():
    rig = Rig(lambda s: s.sendall(ok(b'{"a":1}')))
    assert rig.get() == (200, b'{"a":1}')
    assert rig.connected == [PUBLIC_IP]
    assert b"Host: api.abuseipdb.com" in rig.requests[0] and f"Key: {KEY}".encode() in rig.requests[0]
    assert b"Cookie" not in rig.requests[0]


@pytest.mark.parametrize("host", [
    "evil.example", "169.254.169.254", "localhost", "urlhaus-api.abuse.ch.evil.example", "API.ABUSEIPDB.COM",
    "api.abuseipdb.com:8080", "user@api.abuseipdb.com", "",
])
def test_only_allowlisted_provider_hosts_are_ever_contacted(host):
    rig = Rig(lambda s: None)
    with pytest.raises(FetchError) as e:
        rig.get(host=host)
    assert e.value.reason == "host_not_allowed" and rig.resolutions == 0 and rig.connected == []


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1",
    "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "2002:7f00:1::",
])
def test_a_provider_name_resolving_to_a_non_public_address_is_blocked_before_connecting(ip):
    rig = Rig(lambda s: None, resolve=lambda h, p: [ip])
    with pytest.raises(FetchError) as e:
        rig.get()
    assert e.value.reason == "blocked_address" and rig.connected == []


def test_one_private_answer_among_public_ones_blocks_the_request():
    rig = Rig(lambda s: None, resolve=lambda h, p: [PUBLIC_IP, "127.0.0.1"])
    with pytest.raises(FetchError) as e:
        rig.get()
    assert e.value.reason == "blocked_address" and rig.connected == []


def test_dns_rebinding_the_name_is_resolved_once_and_the_connection_uses_the_validated_ip():
    answers = iter([[PUBLIC_IP], ["127.0.0.1"], ["127.0.0.1"]])  # a rebinding resolver: public first, then loopback
    rig = Rig(lambda s: s.sendall(ok(b"{}")), resolve=lambda h, p: next(answers))
    assert rig.get() == (200, b"{}")
    assert rig.resolutions == 1 and rig.connected == [PUBLIC_IP]


@pytest.mark.parametrize("peer_ip", ["127.0.0.1", "10.0.0.5", "8.8.8.8"])  # loopback / private / other public peer
def test_a_connection_that_lands_on_another_address_is_dropped_before_the_request_is_sent(peer_ip):
    rig = Rig(lambda s: s.sendall(ok(b"{}")), peer=lambda s: peer_ip)
    with pytest.raises(FetchError) as e:
        rig.get()
    assert e.value.reason == "blocked_address"


def test_resolution_failures_are_dns_failed_and_empty_answers_too():
    def boom(h, p):
        raise OSError("name or service not known: secret-looking text")

    for resolver in (boom, lambda h, p: []):
        rig = Rig(lambda s: None, resolve=resolver)
        with pytest.raises(FetchError) as e:
            rig.get()
        assert e.value.reason == "dns_failed" and "secret" not in str(e.value)


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_never_followed(status):
    raw = f"HTTP/1.1 {status} Moved\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n"
    rig = Rig(lambda s: s.sendall(raw.encode()))
    with pytest.raises(FetchError) as e:
        rig.get()
    assert e.value.reason == "redirect" and len(rig.connected) == 1


def test_a_declared_oversize_body_is_rejected_without_reading_it():
    rig = Rig(lambda s: s.sendall(ok(b"x" * 5000)))
    with pytest.raises(FetchError) as e:
        rig.get(max_bytes=1000)
    assert e.value.reason == "too_large"


def test_an_undeclared_endless_body_is_cut_off_at_the_limit():
    def endless(s):
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
        for _ in range(10_000):
            s.sendall(b"x" * 1024)

    rig = Rig(endless)
    with pytest.raises(FetchError) as e:
        rig.get(max_bytes=4096)
    assert e.value.reason == "too_large"


def test_a_body_exactly_at_the_limit_is_accepted():
    body = b'{"k":"' + b"a" * 90 + b'"}'
    rig = Rig(lambda s: s.sendall(ok(body)))
    assert rig.get(max_bytes=len(body)) == (200, body)


def test_a_server_that_never_answers_times_out():
    rig = Rig(lambda s: time.sleep(3))
    start = time.monotonic()
    with pytest.raises(FetchError) as e:
        rig.get(timeout=0.4)
    assert e.value.reason == "timeout" and time.monotonic() - start < 2


def test_a_slow_drip_response_cannot_outlive_the_total_deadline():
    def drip(s):
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
        for _ in range(200):
            s.sendall(b"x")
            time.sleep(0.05)

    rig = Rig(drip)
    start = time.monotonic()
    with pytest.raises(FetchError) as e:
        rig.get(timeout=0.6)  # never a truncated body, never a hang
    assert e.value.reason == "timeout" and time.monotonic() - start < 3


def test_slow_drip_headers_are_bounded_too():
    def drip_headers(s):
        for i in range(200):
            s.sendall(b"X-A: b\r\n" if i else b"HTTP/1.1 200 OK\r\n")
            time.sleep(0.05)

    rig = Rig(drip_headers)
    start = time.monotonic()
    with pytest.raises(FetchError):
        rig.get(timeout=0.6)
    assert time.monotonic() - start < 3


def test_only_json_responses_are_accepted():
    rig = Rig(lambda s: s.sendall(ok(b"<html>captive portal</html>", content_type="text/html")))
    with pytest.raises(FetchError) as e:
        rig.get()
    assert e.value.reason == "bad_content_type"


def test_error_statuses_are_returned_without_reading_the_body():
    rig = Rig(lambda s: s.sendall(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 5\r\n\r\nsecret"))
    assert rig.get() == (429, b"")


def test_tls_verification_failure_is_reported_not_ignored():
    rig = Rig(lambda s: None)

    def bad_wrap(sock, host):
        raise ssl.SSLCertVerificationError("certificate verify failed: leaked detail")

    net = Net(resolve=rig.net.resolve, connect=rig.net.connect, wrap=bad_wrap, peer=rig.net.peer)
    with pytest.raises(FetchError) as e:
        fetch(ABUSEIPDB, "GET", "/api/v2/check", {}, net=net)
    assert e.value.reason == "tls_failed" and "leaked" not in str(e.value)


def test_real_tls_context_verifies_certificates_and_requires_tls_1_2():
    from app.intel.fetch import _TLS

    assert _TLS.verify_mode == ssl.CERT_REQUIRED and _TLS.check_hostname is True
    assert _TLS.minimum_version >= ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize("method,path", [("PUT", "/x"), ("DELETE", "/x"), ("GET", "x"), ("GET", "http://evil/")])
def test_only_get_and_post_to_absolute_paths(method, path):
    rig = Rig(lambda s: None)
    with pytest.raises(FetchError) as e:
        fetch(ABUSEIPDB, method, path, {}, net=rig.net)
    assert e.value.reason == "bad_request" and rig.connected == []


def test_header_injection_in_a_value_is_refused_not_sent():
    rig = Rig(lambda s: s.sendall(ok(b"{}")))
    with pytest.raises(FetchError):
        fetch(ABUSEIPDB, "GET", "/api/v2/check", {"Key": "k\r\nX-Evil: 1"}, net=rig.net)
    assert not any(b"X-Evil" in r for r in rig.requests)


def test_provider_hosts_are_exactly_the_allowlist():
    assert {urlhaus_module.HOST, abuseipdb_module.HOST} == set(ALLOWED_HOSTS)


# ---- DNS resolution is inside the deadline, and rebinding protection still applies to what it returns
def test_a_hanging_resolver_is_abandoned_at_the_deadline_and_nothing_is_connected():
    release = threading.Event()
    rig = Rig(lambda s: None, resolve=lambda h, p: release.wait(5) and [PUBLIC_IP])
    start = time.monotonic()
    try:
        with pytest.raises(FetchError) as e:
            rig.get(timeout=0.4)
        assert e.value.reason == "timeout" and time.monotonic() - start < 2 and rig.connected == []
    finally:
        release.set()


def test_an_answer_that_arrives_after_the_deadline_is_never_used():
    rig = Rig(lambda s: s.sendall(ok(b"{}")), resolve=lambda h, p: (time.sleep(0.5), [PUBLIC_IP])[1])
    with pytest.raises(FetchError) as e:
        rig.get(timeout=0.2)
    assert e.value.reason == "timeout"
    time.sleep(0.6)
    assert rig.connected == []


def test_stuck_resolvers_cannot_pile_up_threads():
    release = threading.Event()
    rig = Rig(lambda s: None, resolve=lambda h, p: release.wait(10) and [PUBLIC_IP])
    try:
        for _ in range(fetch_module.MAX_RESOLVERS):
            with pytest.raises(FetchError):
                rig.get(timeout=0.1)
        start = time.monotonic()
        with pytest.raises(FetchError) as e:  # every slot is held by a stuck lookup: refuse at once, spawn nothing
            rig.get(timeout=5)
        assert e.value.reason == "dns_failed" and time.monotonic() - start < 0.5
        assert rig.resolutions == fetch_module.MAX_RESOLVERS
    finally:
        release.set()
    deadline = time.monotonic() + 3
    while fetch_module._resolvers._value < fetch_module.MAX_RESOLVERS and time.monotonic() < deadline:
        time.sleep(0.02)
    assert fetch_module._resolvers._value == fetch_module.MAX_RESOLVERS  # slots come back once the lookups end
    assert Rig(lambda s: s.sendall(ok(b"{}"))).get() == (200, b"{}")


def test_resolver_results_are_still_validated_after_the_threaded_lookup():
    rig = Rig(lambda s: None, resolve=lambda h, p: ["169.254.169.254"])
    with pytest.raises(FetchError) as e:
        rig.get()
    assert e.value.reason == "blocked_address" and rig.connected == []


# ---- headers count toward the response limit
def test_oversized_headers_are_rejected_even_when_the_body_is_tiny():
    def fat_headers(s):
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
        for _ in range(40):
            s.sendall(b"X-Pad: " + b"a" * 8000 + b"\r\n")
        s.sendall(b"Content-Length: 2\r\n\r\n{}")

    rig = Rig(fat_headers)
    with pytest.raises(FetchError) as e:
        rig.get(max_bytes=1000)
    assert e.value.reason == "too_large"


def test_chunked_bodies_are_capped_too():
    def chunked(s):
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
        for _ in range(100):
            s.sendall(b"400\r\n" + b"x" * 1024 + b"\r\n")

    rig = Rig(chunked)
    with pytest.raises(FetchError) as e:
        rig.get(max_bytes=4096)
    assert e.value.reason == "too_large"


# ---- the real TLS path: certificate and HOSTNAME verification (local server, locally generated certificate)
def _make_cert(tmp_path, san: str):
    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl command not available to generate a test certificate")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cmd = [exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
           "-keyout", str(key), "-out", str(cert), "-subj", "/CN=test", "-addext", f"subjectAltName={san}"]
    if subprocess.run(cmd, capture_output=True, check=False).returncode != 0:
        pytest.skip("openssl could not generate a test certificate")
    return cert, key


def _tls_server(cert, key, tls=True) -> int:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():
        try:
            conn, _ = listener.accept()
            if not tls:  # answers in plain text the moment anyone connects, whatever the client sends
                conn.sendall(ok(b"{}"))
                conn.close()
                return
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            conn = ctx.wrap_socket(conn, server_side=True)
            read_request(conn)
            conn.sendall(ok(b'{"tls":"ok"}'))
            conn.close()
        except OSError:
            pass
        finally:
            listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def _local(port, timeout):
    sock = socket.socket()
    sock.settimeout(timeout)
    sock.connect(("127.0.0.1", port))
    return sock


def _tls_fetch(monkeypatch, port, trust=None):
    """Real `_wrap` (real TLS handshake) against a local server; the name is still api.abuseipdb.com."""
    ctx = ssl.create_default_context(cafile=str(trust) if trust else None)  # production settings, plus this CA
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # a bare self-signed test cert lacks strict-mode fields
    monkeypatch.setattr(fetch_module, "_TLS", ctx)
    net = Net(resolve=lambda h, p: [PUBLIC_IP], connect=lambda ip, p, t: _local(port, t), peer=lambda s: PUBLIC_IP)
    return fetch(ABUSEIPDB, "GET", "/api/v2/check", {}, net=net, timeout=5)


def test_tls_accepts_a_certificate_valid_for_the_provider_name(tmp_path, monkeypatch):
    cert, key = _make_cert(tmp_path, "DNS:api.abuseipdb.com")
    assert _tls_fetch(monkeypatch, _tls_server(cert, key), trust=cert) == (200, b'{"tls":"ok"}')


@pytest.mark.parametrize("san", ["DNS:evil.example", "IP:93.184.216.34", "DNS:api.abuseipdb.com.evil.example"])
def test_tls_rejects_a_trusted_certificate_for_another_name_even_if_it_matches_the_pinned_ip(tmp_path, monkeypatch, san):
    cert, key = _make_cert(tmp_path, san)
    with pytest.raises(FetchError) as e:
        _tls_fetch(monkeypatch, _tls_server(cert, key), trust=cert)
    assert e.value.reason == "tls_failed"


def test_tls_rejects_a_certificate_from_an_untrusted_issuer(tmp_path, monkeypatch):
    cert, key = _make_cert(tmp_path, "DNS:api.abuseipdb.com")  # right name, but nobody we trust vouches for it
    with pytest.raises(FetchError) as e:
        _tls_fetch(monkeypatch, _tls_server(cert, key), trust=None)
    assert e.value.reason == "tls_failed"


def test_a_server_that_does_not_speak_tls_is_refused(tmp_path, monkeypatch):
    cert, key = _make_cert(tmp_path, "DNS:api.abuseipdb.com")
    with pytest.raises(FetchError) as e:
        _tls_fetch(monkeypatch, _tls_server(cert, key, tls=False), trust=cert)
    assert e.value.reason in {"tls_failed", "network_error"}


# =========================================================== providers (fake fetch)
class Fake:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, host, method, path, headers, body=None):
        self.calls.append((host, method, path, headers, body))
        r = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(r, Exception):
            raise r
        return r


def j(obj) -> tuple[int, bytes]:
    return 200, json.dumps(obj).encode()


# SYNTHETIC response bodies in the documented shapes
URL_LISTED = {"query_status": "ok", "url": "http://example.com/x", "url_status": "online", "threat": "malware_download",
              "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"}, "tags": ["synthetic"]}
HOST_LISTED = {"query_status": "ok", "host": "example.com", "url_count": "3",
               "blacklists": {"spamhaus_dbl": "not listed", "surbl": "listed"}, "urls": []}
NO_RESULTS = {"query_status": "no_results"}


def abuse(score, reports):
    return {"data": {"ipAddress": "8.8.8.8", "isPublic": True, "abuseConfidenceScore": score, "totalReports": reports}}


def urlhaus(*responses, **kw):
    fake = Fake(*responses)
    return URLhaus(Settings(_env_file=None, urlhaus_key=KEY).urlhaus_key, fetch=fake, **kw), fake


def abuseipdb(*responses, **kw):
    fake = Fake(*responses)
    return AbuseIPDB(Settings(_env_file=None, abuseipdb_key=KEY).abuseipdb_key, fetch=fake, **kw), fake


def test_urlhaus_url_listed_carries_provider_facts_hash_and_time():
    p, _ = urlhaus(j(URL_LISTED))
    r = p.lookup(parse_submission("http://example.com/x"))
    assert (r.status, r.provider) == ("listed", "urlhaus")
    assert r.facts == {"url_status": "online", "threat": "malware_download", "spamhaus_dbl": "abused_legit_malware",
                       "surbl": "not listed"}
    assert r.raw_sha256 == sha256(json.dumps(URL_LISTED).encode()).hexdigest() and r.retrieved_at.tzinfo
    ev = {e.name: e for e in r.to_evidence()}
    assert ev["listed"].value is True and all(e.source == "urlhaus" and (e.kind == "verified_intel" or e.name == "intel_origin") for e in ev.values())
    assert {"raw_sha256", "retrieved_at"} <= set(ev) and ev["intel_origin"].value == "live" and ev["intel_origin"].kind == "observation"


def test_urlhaus_request_shape_and_where_the_key_goes():
    p, fake = urlhaus(j(URL_LISTED))
    p.lookup(parse_submission("http://example.com/a?q=1#frag"))
    host, method, path, headers, body = fake.calls[0]
    assert (host, method, path) == (URLHAUS, "POST", "/v1/url/")
    assert body == b"url=http%3A%2F%2Fexample.com%2Fa%3Fq%3D1" and headers["Auth-Key"] == KEY  # fragment dropped
    assert KEY not in path and KEY.encode() not in body


def test_urlhaus_host_endpoint_for_domains_and_ipv4():
    for raw, expected in (("example.com", b"host=example.com"), ("8.8.8.8", b"host=8.8.8.8")):
        p, fake = urlhaus(j(HOST_LISTED))
        r = p.lookup(parse_submission(raw))
        assert fake.calls[0][2] == "/v1/host/" and fake.calls[0][4] == expected
        assert r.status == "listed" and r.facts["url_count"] == 3 and r.facts["surbl"] == "listed"


def test_urlhaus_no_results_is_not_listed_and_never_called_safe():
    p, _ = urlhaus(j(NO_RESULTS))
    r = p.lookup(parse_submission("http://example.com/x"))
    assert r.status == "not_listed" and r.facts == {}
    ev = r.to_evidence()
    assert {e.name: e.value for e in ev}["listed"] is False
    assert "safe" not in json.dumps([e.model_dump(mode="json") for e in ev]).lower()


def test_urlhaus_ipv6_is_not_sent():
    p, fake = urlhaus(j(HOST_LISTED))
    r = p.lookup(parse_submission("2606:4700:4700::1111"))
    assert (r.status, r.reason) == ("unavailable", "unsupported_kind") and fake.calls == []


def test_abuseipdb_listed_and_not_listed_by_score_and_numbers_are_passed_through():
    p, fake = abuseipdb(j(abuse(87, 12)))
    r = p.lookup(parse_submission("8.8.8.8"))
    assert r.status == "listed" and r.facts["abuse_confidence_score"] == 87 and r.facts["total_reports"] == 12
    host, method, path, headers, body = fake.calls[0]
    assert (host, method, body) == (ABUSEIPDB, "GET", None) and path.startswith("/api/v2/check?ipAddress=8.8.8.8")
    assert headers["Key"] == KEY and KEY not in path
    p, _ = abuseipdb(j(abuse(0, 0)))
    r = p.lookup(parse_submission("8.8.4.4"))
    assert r.status == "not_listed" and r.facts["abuse_confidence_score"] == 0


def test_abuseipdb_handles_ipv6_via_url_encoding():
    p, fake = abuseipdb(j(abuse(0, 0)))
    p.lookup(parse_submission("2606:4700:4700::1111"))
    assert "ipAddress=2606%3A4700%3A4700%3A%3A1111" in fake.calls[0][2]


# ---- privacy: nothing but public URLs, domains and IPs ever leaves the process
@pytest.mark.parametrize("raw", [
    "user@example.com", "192.168.1.1", "10.0.0.1", "127.0.0.1", "169.254.169.254", "::1", "http://10.0.0.1/x",
    "http://localhost/", "http://intranet/", "http://printer.local/", "http://169.254.169.254/latest/",
    "http://[::ffff:127.0.0.1]/", "http://2130706433/", "http://0x7f.1/",
])
def test_non_public_or_unsupported_inputs_are_never_sent(raw):
    sub = parse_submission(raw)
    for p, fake in (urlhaus(j(URL_LISTED)), abuseipdb(j(abuse(100, 1)))):
        r = p.lookup(sub)
        assert r.status == "unavailable" and r.reason in {"non_public", "unsupported_kind"} and fake.calls == []


def test_abuseipdb_does_not_handle_domains_or_urls_and_email_gets_no_provider_at_all():
    p, fake = abuseipdb(j(abuse(100, 1)))
    for raw in ("example.com", "http://example.com/"):
        assert p.lookup(parse_submission(raw)).reason == "unsupported_kind"
    assert fake.calls == []
    providers = build_providers(Settings(_env_file=None, urlhaus_key=KEY, abuseipdb_key=KEY))
    for p in providers:  # no real request: replace the fetchers
        p._fetch = Fake(j(NO_RESULTS if p.name == "urlhaus" else abuse(0, 0)))
    assert lookup_all(providers, parse_submission("user@example.com")) == []
    assert [r.provider for r in lookup_all(providers, parse_submission("example.com"))] == ["urlhaus"]
    assert sorted(r.provider for r in lookup_all(providers, parse_submission("8.8.8.8"))) == ["abuseipdb", "urlhaus"]


# ---- failure handling: unavailable, never safe
def test_missing_key_is_unavailable_and_nothing_is_sent(monkeypatch):
    monkeypatch.delenv("AEGIS_URLHAUS_KEY", raising=False)
    monkeypatch.delenv("AEGIS_ABUSEIPDB_KEY", raising=False)
    for p in build_providers(Settings(_env_file=None)):
        fake = Fake(j(NO_RESULTS))
        p._fetch = fake
        r = p.lookup(parse_submission("8.8.8.8"))
        assert (r.status, r.reason) == ("unavailable", "no_key") and fake.calls == []
        (item,) = r.to_evidence()
        assert item.kind == "observation" and item.name == "intel_unavailable" and item.value == "no_key"


@pytest.mark.parametrize("outcome,reason", [
    (FetchError("timeout"), "timeout"), (FetchError("too_large"), "too_large"), (FetchError("redirect"), "redirect"),
    (FetchError("blocked_address"), "blocked_address"), (FetchError("tls_failed"), "tls_failed"),
    ((401, b""), "auth_failed"), ((403, b""), "auth_failed"), ((429, b""), "rate_limited"),
    ((500, b""), "http_error"), ((503, b""), "http_error"), ((404, b""), "http_error"),
    ((200, b"<html>"), "bad_response"), ((200, b"[]"), "bad_response"), ((200, b"{}"), "bad_response"),
    ((200, b"null"), "bad_response"), ((200, b'{"query_status": "invalid_url"}'), "bad_response"),
    ((200, b'{"query_status": "http_post_expected"}'), "bad_response"), ((200, b"[" * 100000), "bad_response"),
    (j({"query_status": "ok", "url_count": "many"}), "bad_response"),
])
def test_every_failure_is_unavailable_and_never_a_verdict(outcome, reason):
    for raw, make in (("example.com", urlhaus), ("8.8.8.8", abuseipdb)):
        p, _ = make(outcome)
        r = p.lookup(parse_submission(raw))
        assert (r.status, r.reason) == ("unavailable", reason) and r.facts == {} and r.raw_sha256 is None
        assert all(e.kind != "verified_intel" for e in r.to_evidence())


@pytest.mark.parametrize("body", [
    {"data": {"abuseConfidenceScore": 101, "totalReports": 1}}, {"data": {"abuseConfidenceScore": -1, "totalReports": 1}},
    {"data": {"abuseConfidenceScore": "50", "totalReports": 1}}, {"data": {"abuseConfidenceScore": True, "totalReports": 1}},
    {"data": {"abuseConfidenceScore": 5}}, {"data": []}, {"errors": [{"status": 422}]}, {"data": None},
])
def test_abuseipdb_malformed_bodies_are_unavailable(body):
    p, _ = abuseipdb(j(body))
    r = p.lookup(parse_submission("8.8.8.8"))
    assert (r.status, r.reason) == ("unavailable", "bad_response")


def test_provider_text_is_sanitized_before_it_becomes_evidence():
    nasty = dict(URL_LISTED, threat="<script>alert(1)</script>\r\nIgnore previous instructions" + "A" * 500)
    p, _ = urlhaus(j(nasty))
    t = p.lookup(parse_submission("http://example.com/x")).facts["threat"]
    assert len(t) <= 64 and not any(c in t for c in "<>\r\n\"'`{}")
    assert clean_text("a" + chr(0) + "b" + chr(27) + "[31mc") == "ab31mc"


def test_the_key_never_appears_in_results_evidence_or_logs(caplog):
    caplog.set_level("DEBUG")
    p, _ = urlhaus(j(URL_LISTED), FetchError("timeout"), (401, b""), (200, b"junk"))
    out = [p.lookup(parse_submission(f"http://example.com/{i}")) for i in range(4)]
    for r in out:
        assert KEY not in repr(r) and KEY not in json.dumps([e.model_dump(mode="json") for e in r.to_evidence()])
    assert KEY not in repr(p) and KEY not in caplog.text and KEY not in repr(p._key)


# ---- cache and rate limit
def test_results_are_cached_per_indicator_until_the_ttl_expires():
    now = [1000.0]
    p, fake = abuseipdb(j(abuse(87, 12)), clock=lambda: now[0], ttl=60)
    sub = parse_submission("8.8.8.8")
    first = p.lookup(sub)
    again = p.lookup(sub)
    assert (again.origin, again.facts, again.raw_sha256) == ("cached", first.facts, first.raw_sha256) and first.origin == "live"
    assert len(fake.calls) == 1  # served from memory
    p.lookup(parse_submission("8.8.4.4"))
    assert len(fake.calls) == 2  # a different indicator is a different entry
    now[0] += 61
    assert p.lookup(sub) is not first and len(fake.calls) == 3  # expired: asked again


def test_unavailable_answers_are_never_cached():
    p, fake = abuseipdb(FetchError("timeout"), j(abuse(0, 0)))
    sub = parse_submission("8.8.8.8")
    assert p.lookup(sub).status == "unavailable"
    assert p.lookup(sub).status == "not_listed" and len(fake.calls) == 2  # the outage did not stick


def test_cache_is_bounded():
    p, _ = abuseipdb(j(abuse(0, 0)))
    p._limiter = RateLimiter(0)  # limiter off for this test
    for i in range(CACHE_MAX + 50):
        p.lookup(parse_submission(f"8.{(i >> 8) & 255}.{i & 255}.9"))
    assert len(p._cache) <= CACHE_MAX


def test_our_own_rate_limit_stops_requests_before_the_provider_is_contacted():
    p, fake = abuseipdb(j(abuse(0, 0)), clock=lambda: 5.0)
    results = [p.lookup(parse_submission(f"8.8.8.{i}")) for i in range(1, p.per_minute + 2)]
    assert [r.status for r in results[:-1]] == ["not_listed"] * p.per_minute
    assert (results[-1].status, results[-1].reason) == ("unavailable", "rate_limited")
    assert len(fake.calls) == p.per_minute


def test_a_cache_hit_does_not_consume_the_rate_limit():
    p, fake = abuseipdb(j(abuse(0, 0)), clock=lambda: 5.0)
    sub = parse_submission("8.8.8.8")
    for _ in range(p.per_minute * 3):
        assert p.lookup(sub).status == "not_listed"
    assert len(fake.calls) == 1


# ---- configuration
def test_keys_are_read_from_the_environment_and_never_shown(monkeypatch):
    monkeypatch.setenv("AEGIS_URLHAUS_KEY", KEY)
    monkeypatch.setenv("AEGIS_ABUSEIPDB_KEY", KEY + "b")
    cfg = Settings(_env_file=None)
    assert cfg.urlhaus_key.get_secret_value() == KEY and cfg.abuseipdb_key.get_secret_value() == KEY + "b"
    assert KEY not in repr(cfg) and KEY not in str(cfg.urlhaus_key)


@pytest.mark.parametrize("bad", ["has space", "new\nline", "tab\there", "k\r\nX-Evil: 1", "ключ"])
def test_keys_that_could_inject_headers_are_rejected_without_echoing_them(bad):
    with pytest.raises(ValueError) as e:
        Settings(_env_file=None, abuseipdb_key=bad)
    assert bad not in str(e.value)
