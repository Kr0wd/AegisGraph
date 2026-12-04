"""Submission validation: turn one untrusted string (URL, domain, IP, email, file hash, CVE id or actor name) into a
typed, normalized, classified `Submission`. Pure functions, no network, no DNS.

Limits worth knowing (also in the README):
- Host classification is lexical. A public-looking name can still resolve to a private address (DNS
  rebinding), so any code that connects must re-check the resolved IP at connect time.
- Homoglyph detection uses a small curated Cyrillic/Greek table plus mixed-script detection; it is a flag for
  review, not proof of abuse, and does not catch ASCII look-alikes ("rn" vs "m").
- Only http/https URLs are accepted; quoted/SMTPUTF8 email local parts are rejected.
- Hashes are bare hex (md5/sha1/sha256), CVE ids are CVE-YYYY-NNNN+, and an actor needs the explicit prefix
  `actor:` (a name cannot be told apart from a host). These kinds have no host: host is "" and host_class
  "not_applicable". Actor names are ASCII letters, digits, spaces and . _ ' - (up to 64 characters).

Errors are `SubmissionError` with fixed messages: the rejected input is never echoed (it may be hostile or
contain secrets).
"""

import ipaddress
import re
import unicodedata
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, computed_field

MAX_INPUT = 2048  # raw string, URLs included
MAX_EMAIL = 254
MAX_LOCAL = 64
MAX_HOST = 253
MAX_LABEL = 63

Kind = Literal["url", "domain", "ip", "email", "hash", "cve", "actor"]
HostClass = Literal[
    "public", "loopback", "private", "link_local", "metadata", "multicast", "unspecified", "reserved", "internal_name",
    "not_applicable",  # hash, cve and actor submissions have no host
]
Flag = Literal[
    "defanged", "assumed_scheme", "userinfo", "nonstandard_port", "obfuscated_ip", "punycode", "idn", "mixed_script",
    "homoglyph",
]

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_LOCAL = re.compile(r"^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
_NUMERIC_PART = re.compile(r"^(0x[0-9a-f]*|\d+)$", re.IGNORECASE)
_DEFAULT_PORT = {"http": 80, "https": 443}
_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".lan", ".intranet")
_METADATA_IPS = {ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254")}
_HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"^[0-9a-f]+$")
_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
_ACTOR_PREFIX = re.compile(r"^actor\s*:(.*)$", re.IGNORECASE | re.DOTALL)
_ACTOR = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 ._'-]{0,62}[A-Za-z0-9._'])?$")
_DOTS = str.maketrans({"。": ".", "｡": "."})  # ideographic full stops: IDNA treats them as dots

_REFANG = [  # applied in order
    (re.compile(r"^hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[://\]|\(://\)"), "://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[:\]"), ":"),
]

# Letters that render like a Latin letter. Curated, not exhaustive (see module docstring).
_CONFUSABLE = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t", "н": "h", "в": "b",
    "ο": "o", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "χ": "x", "υ": "u", "α": "a", "ε": "e",
    "ɡ": "g", "ı": "i",
}


class SubmissionError(ValueError):
    """The input is not an acceptable submission. The message never contains the input."""


class Submission(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: Kind
    # Normalized form. For emails this is the only stored form of the address; for URLs credentials and
    # fragment are removed. Excluded from repr() so it does not leak through debug output.
    value: str = Field(repr=False, max_length=MAX_INPUT)
    host: str = Field(max_length=MAX_HOST)  # ASCII/punycode form, IPv6 without brackets
    host_unicode: str | None = None  # decoded form, only when it differs from `host`
    host_class: HostClass
    flags: tuple[Flag, ...] = ()

    @computed_field  # type: ignore[prop-decorator]
    @property
    def ssrf_safe(self) -> bool:
        """True only for hosts that are globally routable by their form, or for kinds with no host at all (nothing is
        connected to). Not a guarantee (see module docstring)."""
        return self.host_class in ("public", "not_applicable")

    def log_fields(self) -> dict:
        """Safe to log: no email, path, query or credentials."""
        out: dict = {"kind": self.kind, "host": self.host, "host_class": self.host_class, "flags": list(self.flags)}
        if self.kind == "email":
            out["email"] = self.redacted_email()
        return out

    def redacted_email(self) -> str:
        local, _, domain = self.value.partition("@")
        return f"{local[:1]}***@{domain}"


def parse_submission(raw: str) -> Submission:
    if not isinstance(raw, str):
        raise SubmissionError("submission must be a string")
    if len(raw) > MAX_INPUT:
        raise SubmissionError("submission is too long")
    text = raw.strip()
    if not text:
        raise SubmissionError("submission is empty")
    if m := _ACTOR_PREFIX.match(text):  # before the character check: a name legitimately contains spaces
        return _actor(m.group(1))
    # Control, format (zero-width, bidi overrides), separator characters and backslashes have no place in an
    # indicator and enable spoofing/smuggling.
    if any(unicodedata.category(c)[0] in "CZ" for c in text) or "\\" in text:
        raise SubmissionError("submission contains forbidden characters")

    if _HEX.match(text.lower()) and len(text) in _HASH_LEN:
        return _no_host("hash", text.lower())
    if cve := _CVE.match(text.upper()):
        if not 1999 <= int(cve.group(1)) <= 2999:
            raise SubmissionError("invalid CVE id")
        return _no_host("cve", text.upper())

    flags: list[Flag] = []
    text, changed = _refang(text)
    if changed:
        flags.append("defanged")

    if "://" in text:
        return _url(text, flags)
    if "@" in text:
        return _email(text, flags)
    if any(c in text for c in "/?#"):
        flags.append("assumed_scheme")
        return _url("http://" + text, flags)
    return _bare_host(text, flags)


def _refang(text: str) -> tuple[str, bool]:
    out = text
    for pat, repl in _REFANG:
        out = pat.sub(repl, out)
    return out, out != text


# ---------------------------------------------------------------- hosts


def _legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """inet_aton forms that resolvers/browsers accept: 2130706433, 0x7f.1, 0177.0.0.1, 127.1."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_NUMERIC_PART.match(p) for p in parts):
        return None
    nums = []
    for p in parts:
        try:
            if p[:2].lower() == "0x":
                nums.append(int(p[2:], 16))  # noqa: FURB166 - int(p, 16) would accept and reject different inputs
            elif len(p) > 1 and p[0] == "0":
                nums.append(int(p, 8))
            else:
                nums.append(int(p))
        except ValueError:
            return None
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(nums)):
        return None
    value = last
    for i, n in enumerate(head):
        value |= n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def _classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> HostClass:
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour  # ::ffff:127.0.0.1 and 2002:7f00:1:: reach the embedded IPv4
        if embedded is not None:
            return _classify_ip(embedded)
    if ip in _METADATA_IPS:
        return "metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    return "public" if ip.is_global else "reserved"


def _classify_name(host: str) -> HostClass:
    if "." not in host or host.endswith(_INTERNAL_SUFFIXES):
        return "internal_name"
    return "public"


def _parse_host(
    host: str, flags: list[Flag], *, allow_single_label: bool, allow_ip: bool
) -> tuple[str, str | None, HostClass]:
    """Normalize a host string -> (ascii host, unicode host or None, class). Appends flags."""
    if not host:
        raise SubmissionError("host is missing")
    if ":" in host:  # IPv6 literal (brackets already stripped by the caller)
        try:
            ip6 = ipaddress.IPv6Address(host.split("%")[0])
        except ValueError:
            raise SubmissionError("invalid host") from None
        if not allow_ip:
            raise SubmissionError("an IP address is not allowed here")
        return str(ip6), None, _classify_ip(ip6)

    host = unicodedata.normalize("NFKC", host).translate(_DOTS).lower().rstrip(".")
    if not host or len(host) > MAX_HOST:
        raise SubmissionError("invalid host")

    ip4 = _legacy_ipv4(host)
    if ip4 is not None:
        if not allow_ip:
            raise SubmissionError("an IP address is not allowed here")
        if str(ip4) != host:
            flags.append("obfuscated_ip")
        return str(ip4), None, _classify_ip(ip4)

    try:
        ascii_host = ".".join(lb.encode("idna").decode("ascii") if lb else "" for lb in host.split("."))
        unicode_host = ascii_host.encode("ascii").decode("idna")
    except UnicodeError:
        raise SubmissionError("invalid host") from None
    labels = ascii_host.split(".")
    if len(ascii_host) > MAX_HOST or not all(_LABEL.match(lb) and len(lb) <= MAX_LABEL for lb in labels):
        raise SubmissionError("invalid host")
    if labels[-1].isdigit():
        raise SubmissionError("invalid host")  # a numeric last label is a malformed IP, never a TLD
    if len(labels) < 2 and not allow_single_label:
        raise SubmissionError("invalid host")

    if any(lb.startswith("xn--") for lb in labels):
        flags.append("punycode")
    if unicode_host != ascii_host:
        flags.append("idn")
        _homoglyph_flags(unicode_host, flags)
    return ascii_host, (unicode_host if unicode_host != ascii_host else None), _classify_name(ascii_host)


def _homoglyph_flags(unicode_host: str, flags: list[Flag]) -> None:
    for label in unicode_host.split("."):
        if label.isascii():
            continue
        scripts = {unicodedata.name(c, "UNKNOWN").split()[0] for c in label if c.isalpha()}
        if len(scripts) > 1 and "mixed_script" not in flags:
            flags.append("mixed_script")
        # whole label made only of Latin look-alikes, e.g. Cyrillic "аррӏе"
        if all(c.isascii() or c in _CONFUSABLE for c in label) and "homoglyph" not in flags:
            flags.append("homoglyph")


# ---------------------------------------------------------------- kinds


def hash_algorithm(value: str) -> str:
    """md5, sha1 or sha256, from the length of a normalized hash submission."""
    return _HASH_LEN[len(value)]


def _no_host(kind: Kind, value: str) -> Submission:
    return Submission(kind=kind, value=value, host="", host_class="not_applicable")


def _actor(name: str) -> Submission:
    name = re.sub(r" +", " ", name.strip())
    if not _ACTOR.match(name):
        raise SubmissionError("invalid actor name")
    return _no_host("actor", name)


def _bare_host(text: str, flags: list[Flag]) -> Submission:
    host, host_unicode, cls = _parse_host(text, flags, allow_single_label=False, allow_ip=True)
    kind: Kind = "ip" if _is_ip(host) else "domain"
    return Submission(kind=kind, value=host, host=host, host_unicode=host_unicode, host_class=cls, flags=tuple(flags))


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _url(text: str, flags: list[Flag]) -> Submission:
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise SubmissionError("invalid url") from None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORT:
        raise SubmissionError("only http and https urls are accepted")

    netloc = parts.netloc
    if "@" in netloc:  # https://paypal.com@evil.com : the real host is after the last '@'
        flags.append("userinfo")
        netloc = netloc.rpartition("@")[2]
    if netloc.startswith("["):
        host_raw = netloc[1 : netloc.find("]")] if "]" in netloc else ""
    else:
        host_raw = netloc.rpartition(":")[0] if ":" in netloc else netloc
    host, host_unicode, cls = _parse_host(host_raw, flags, allow_single_label=True, allow_ip=True)

    if port is not None and not 1 <= port <= 65535:
        raise SubmissionError("invalid port")
    value = f"{scheme}://[{host}]" if ":" in host else f"{scheme}://{host}"
    if port is not None and port != _DEFAULT_PORT[scheme]:
        flags.append("nonstandard_port")
        value += f":{port}"
    value += (parts.path or "/") + (f"?{parts.query}" if parts.query else "")  # fragment dropped
    if len(value) > MAX_INPUT:
        raise SubmissionError("submission is too long")
    return Submission(
        kind="url", value=value, host=host, host_unicode=host_unicode, host_class=cls, flags=tuple(dict.fromkeys(flags))
    )


def _email(text: str, flags: list[Flag]) -> Submission:
    if len(text) > MAX_EMAIL:
        raise SubmissionError("email is too long")
    local, _, domain = text.rpartition("@")
    local = local.lower()  # local parts are technically case-sensitive; real providers are not, and we dedupe
    if not 1 <= len(local) <= MAX_LOCAL or not local.isascii() or not _LOCAL.match(local):
        raise SubmissionError("invalid email")
    host, host_unicode, cls = _parse_host(domain, flags, allow_single_label=False, allow_ip=False)
    return Submission(
        kind="email", value=f"{local}@{host}", host=host, host_unicode=host_unicode, host_class=cls,
        flags=tuple(dict.fromkeys(flags)),
    )
