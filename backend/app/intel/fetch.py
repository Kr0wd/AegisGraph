"""The one guarded outbound HTTPS client for threat-intel providers (PLAN-v2 design rule 4). Standard library only.

Guarantees, in the order they are applied to every request:
1. The host must be on a fixed allowlist of provider API hosts; nothing a user submitted is ever a host here.
2. DNS rebinding: the name is resolved (on a helper thread, abandoned at the deadline), EVERY resulting address must classify as public (same classifier as
   submission validation), and the connection goes to that validated literal IP, so the name is never resolved a
   second time. The connected peer is then checked again (it must be the pinned IP and still public), immediately
   before TLS and the request.
3. TLS 1.2+ with certificate and hostname verification against the original name (SNI), https only.
4. No redirects (3xx fails), no cookies, no proxies, JSON responses only.
5. One wall-clock deadline covering DNS, connect, TLS and the whole response (checked before every read and
   write, so slow-drip headers or bodies cannot outlive it), and a cap on the total bytes read from the socket
   (headers included) so neither a huge body nor huge headers can be forced into memory.

Every failure is a `FetchError` carrying one of a few fixed reasons: never the URL, headers, key or response text.

Known limit: getaddrinfo cannot be interrupted, so a resolution that hangs keeps its daemon thread until the OS
resolver gives up. The caller is released at the deadline regardless, and at most MAX_RESOLVERS such threads exist at
once: beyond that new lookups fail immediately ("dns_failed") instead of piling up threads.
"""

import http.client
import io
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from app.ingest.submission import (
    _classify_ip,  # the same public/private/metadata classification as submissions
)

ALLOWED_HOSTS: Final = frozenset({"urlhaus-api.abuse.ch", "api.abuseipdb.com"})
DEFAULT_TIMEOUT_S: Final = 5.0
DEFAULT_MAX_BYTES: Final = 256 * 1024
HEADER_ALLOWANCE: Final = 16 * 1024  # bytes read beyond the body limit: status line, headers, chunk framing
MAX_RESOLVERS: Final = 8
_CHUNK = 8192
_resolvers = threading.BoundedSemaphore(MAX_RESOLVERS)

_TLS = ssl.create_default_context()  # verifies certificates and hostnames
_TLS.minimum_version = ssl.TLSVersion.TLSv1_2


class FetchError(Exception):
    """The request did not produce a trustworthy response. `reason` is a fixed token, safe to log and store."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _resolve(host: str, port: int) -> list[str]:
    return list(dict.fromkeys(info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))


def _connect(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)  # a literal IP: no further name resolution


def _wrap(sock: socket.socket, host: str) -> socket.socket:
    return _TLS.wrap_socket(sock, server_hostname=host)


def _peer(sock: socket.socket) -> str:
    return sock.getpeername()[0]


def _resolve_within(net: "Net", host: str, port: int, timeout: float) -> list[str]:
    """net.resolve on a daemon thread, abandoned at the deadline. Runs at most MAX_RESOLVERS at a time."""
    if not _resolvers.acquire(blocking=False):
        raise FetchError("dns_failed")
    out: list = []
    done = threading.Event()

    def work() -> None:
        try:
            out.append(net.resolve(host, port))
        except BaseException as e:  # noqa: BLE001 - handed to the caller, which maps it to a fixed reason
            out.append(e)
        finally:
            done.set()
            _resolvers.release()

    try:
        threading.Thread(target=work, daemon=True).start()
    except RuntimeError:
        _resolvers.release()
        raise FetchError("dns_failed") from None
    if not done.wait(timeout):
        raise FetchError("timeout")
    if isinstance(out[0], BaseException):
        raise out[0]
    return out[0]


@dataclass(frozen=True)
class Net:
    """The network seams, replaceable in tests so no real connection is ever needed."""

    resolve: Callable[[str, int], list[str]] = _resolve
    connect: Callable[[str, int, float], socket.socket] = _connect
    wrap: Callable[[socket.socket, str], socket.socket] = _wrap
    peer: Callable[[socket.socket], str] = _peer


def _public(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if _classify_ip(addr) != "public":
        raise FetchError("blocked_address")
    return addr


class _Reader(io.RawIOBase):
    def __init__(self, guarded: "_Deadline") -> None:
        self._g = guarded

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int:
        self._g.sock.settimeout(self._g.left())
        n = self._g.sock.recv_into(buf)
        self._g.received += n
        if self._g.received > self._g.limit:
            raise FetchError("too_large")
        return n

    def close(self) -> None:
        if not self.closed:
            super().close()
            self._g.release()


class _Deadline:
    """Wraps the connected socket so every read and write is limited by what is left of one total deadline."""

    def __init__(self, sock: socket.socket, deadline: float, limit: int) -> None:
        self.sock, self._deadline, self._readers, self._closed = sock, deadline, 0, False
        self.received, self.limit = 0, limit

    def left(self) -> float:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return left

    def sendall(self, data) -> None:
        self.sock.settimeout(self.left())
        self.sock.sendall(data)

    def makefile(self, *_args, **_kw) -> io.BufferedReader:  # what http.client reads the response through
        self._readers += 1
        return io.BufferedReader(_Reader(self))

    def release(self) -> None:
        self._readers -= 1
        self.close()

    def close(self) -> None:  # like socket.makefile: the socket really closes once its readers are done too
        self._closed = True
        if self._readers <= 0:
            self.sock.close()


class _Pinned(http.client.HTTPSConnection):
    """Connects to one pre-validated IP while presenting (and verifying) the provider's hostname."""

    def __init__(self, host: str, ip: str, net: Net, deadline: float, limit: int) -> None:
        super().__init__(host, 443)
        self._ip, self._net, self._deadline, self._limit = ip, net, deadline, limit

    def connect(self) -> None:
        sock = self._net.connect(self._ip, 443, max(0.1, self._deadline - time.monotonic()))
        try:
            if _public(self._net.peer(sock)) != ipaddress.ip_address(self._ip):  # still the address we validated
                raise FetchError("blocked_address")
            self.sock = _Deadline(self._net.wrap(sock, self.host), self._deadline, self._limit)
        except BaseException:
            sock.close()
            raise


def fetch(
    host: str,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_BYTES,
    net: Net = Net(),
) -> tuple[int, bytes]:
    """One request to an allowlisted provider host. Returns (status, body); raises FetchError otherwise."""
    if host not in ALLOWED_HOSTS:
        raise FetchError("host_not_allowed")
    if not path.startswith("/") or method not in {"GET", "POST"}:
        raise FetchError("bad_request")
    deadline = time.monotonic() + timeout
    try:
        ips = _resolve_within(net, host, 443, max(0.1, deadline - time.monotonic()))
        if not ips:
            raise FetchError("dns_failed")
        pinned = [str(_public(ip)) for ip in ips]  # one non-public answer poisons the lot: do not pick around it
    except FetchError:
        raise
    except (OSError, ValueError):
        raise FetchError("dns_failed") from None

    conn = _Pinned(host, pinned[0], net, deadline, max_bytes + HEADER_ALLOWANCE)
    resp = None
    try:
        conn.request(method, path, body=body, headers={"Connection": "close", **headers})
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise FetchError("redirect")
        if resp.status != 200:
            return resp.status, b""  # error bodies are never read or kept
        if "json" not in (resp.getheader("Content-Type") or "").lower():
            raise FetchError("bad_content_type")
        length = resp.getheader("Content-Length")
        if length is not None and (not length.isdigit() or int(length) > max_bytes):
            raise FetchError("too_large")
        data = bytearray()
        while chunk := resp.read(min(_CHUNK, max_bytes + 1 - len(data))):
            data += chunk
            if len(data) > max_bytes:
                raise FetchError("too_large")
        return resp.status, bytes(data)
    except FetchError:
        raise
    except TimeoutError:
        raise FetchError("timeout") from None
    except ssl.SSLError:
        raise FetchError("tls_failed") from None
    except (OSError, http.client.HTTPException, ValueError):
        raise FetchError("network_error") from None
    finally:
        if resp is not None:
            resp.close()
        conn.close()
