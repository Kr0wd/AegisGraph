import ipaddress

import pytest
from pydantic import ValidationError

from app.ingest.submission import MAX_INPUT, Submission, SubmissionError, parse_submission

SECRET = "hunter2"


def p(raw: str) -> Submission:
    return parse_submission(raw)


# raw -> (kind, normalized value, host, host_class, flags that must be present)
VALID = [
    ("https://Example.COM/a/b?x=1#frag", "url", "https://example.com/a/b?x=1", "example.com", "public", set()),
    ("example.com/path", "url", "http://example.com/path", "example.com", "public", {"assumed_scheme"}),
    ("http://example.com:8080", "url", "http://example.com:8080/", "example.com", "public", {"nonstandard_port"}),
    ("https://example.com:443/", "url", "https://example.com/", "example.com", "public", set()),
    ("Example.COM.", "domain", "example.com", "example.com", "public", set()),
    ("sub.deep.example.co.uk", "domain", "sub.deep.example.co.uk", "sub.deep.example.co.uk", "public", set()),
    ("8.8.8.8", "ip", "8.8.8.8", "8.8.8.8", "public", set()),
    ("2001:4860:4860::8888", "ip", "2001:4860:4860::8888", "2001:4860:4860::8888", "public", set()),
    (
        "http://[2001:4860:4860::8888]:8080/x", "url", "http://[2001:4860:4860::8888]:8080/x",
        "2001:4860:4860::8888", "public", {"nonstandard_port"},
    ),
    ("Alice.Smith+tag@Example.COM", "email", "alice.smith+tag@example.com", "example.com", "public", set()),
    # defanging
    (
        "hxxps://evil[.]example[.]com/login", "url", "https://evil.example.com/login",
        "evil.example.com", "public", {"defanged"},
    ),
    ("HXXP[://]evil(.)test{.}com", "url", "http://evil.test.com/", "evil.test.com", "public", {"defanged"}),
    ("evil[.]example[.]com", "domain", "evil.example.com", "evil.example.com", "public", {"defanged"}),
    ("bob[at]example[dot]com", "email", "bob@example.com", "example.com", "public", {"defanged"}),
    ("1[.]2[.]3[.]4", "ip", "1.2.3.4", "1.2.3.4", "public", {"defanged"}),
    # credentials are dropped from the stored URL, but flagged
    ("https://paypal.com@evil.example/", "url", "https://evil.example/", "evil.example", "public", {"userinfo"}),
    (f"https://user:{SECRET}@example.com/", "url", "https://example.com/", "example.com", "public", {"userinfo"}),
    # IDN / punycode
    (
        "xn--bcher-kva.example", "domain", "xn--bcher-kva.example", "xn--bcher-kva.example", "public",
        {"punycode", "idn"},
    ),
    ("bücher.example", "domain", "xn--bcher-kva.example", "xn--bcher-kva.example", "public", {"idn"}),
    ("ｅｘａｍｐｌｅ．ｃｏｍ", "domain", "example.com", "example.com", "public", set()),  # full-width -> NFKC
    ("example。com", "domain", "example.com", "example.com", "public", set()),  # ideographic full stop
]


@pytest.mark.parametrize("raw,kind,value,host,cls,flags", VALID)
def test_valid(raw, kind, value, host, cls, flags):
    s = p(raw)
    assert (s.kind, s.value, s.host, s.host_class) == (kind, value, host, cls)
    assert flags <= set(s.flags)
    if not flags:
        assert s.flags == ()
    assert s.ssrf_safe is (cls == "public")


# SSRF classification: raw -> host_class (and normalized host)
SSRF = [
    ("http://127.0.0.1/", "loopback", "127.0.0.1"),
    ("http://127.1/", "loopback", "127.0.0.1"),  # short form
    ("http://2130706433/", "loopback", "127.0.0.1"),  # decimal
    ("http://0x7f.0.0.1/", "loopback", "127.0.0.1"),  # hex
    ("http://0177.0.0.1/", "loopback", "127.0.0.1"),  # octal
    ("http://0x7f000001/", "loopback", "127.0.0.1"),
    ("http://[::1]/", "loopback", "::1"),
    ("http://[::ffff:127.0.0.1]/", "loopback", ipaddress.ip_address("::ffff:127.0.0.1").compressed),  # IPv4-mapped; text form varies by Python patch
    ("http://[2002:7f00:1::]/", "loopback", "2002:7f00:1::"),  # 6to4 embedding 127.0.0.1
    ("http://169.254.169.254/latest/meta-data/", "metadata", "169.254.169.254"),
    ("http://2852039166/", "metadata", "169.254.169.254"),
    ("http://[fd00:ec2::254]/", "metadata", "fd00:ec2::254"),
    ("http://169.254.1.1/", "link_local", "169.254.1.1"),
    ("http://10.0.0.5/", "private", "10.0.0.5"),
    ("http://192.168.1.1/", "private", "192.168.1.1"),
    ("http://172.16.0.1/", "private", "172.16.0.1"),
    ("http://[fd12::1]/", "private", "fd12::1"),
    ("http://100.64.0.1/", "reserved", "100.64.0.1"),  # CGNAT: not global, not RFC1918
    ("http://0.0.0.0/", "unspecified", "0.0.0.0"),
    ("http://224.0.0.1/", "multicast", "224.0.0.1"),
    ("http://localhost/", "internal_name", "localhost"),
    ("http://LOCALHOST./", "internal_name", "localhost"),
    ("http://foo.localhost/", "internal_name", "foo.localhost"),
    ("http://printer.local/", "internal_name", "printer.local"),
    ("http://metadata.google.internal/", "internal_name", "metadata.google.internal"),
    ("http://intranet/", "internal_name", "intranet"),  # single label
    ("http://8.8.8.8/", "public", "8.8.8.8"),
]


@pytest.mark.parametrize("raw,cls,host", SSRF)
def test_ssrf_classification(raw, cls, host):
    s = p(raw)
    assert (s.host_class, s.host) == (cls, host)
    assert s.ssrf_safe is (cls == "public")


@pytest.mark.parametrize("raw", ["http://2130706433/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://127.1/"])
def test_obfuscated_ip_is_flagged(raw):
    assert "obfuscated_ip" in p(raw).flags


def test_short_dotted_form_is_normalized_and_flagged():
    s = p("1.2.3")  # inet_aton: 1.2.0.3
    assert (s.kind, s.host, "obfuscated_ip" in s.flags) == ("ip", "1.2.0.3", True)


def test_plain_ip_is_not_flagged_obfuscated():
    assert "obfuscated_ip" not in p("http://127.0.0.1/").flags


@pytest.mark.parametrize(
    "raw,flags",
    [
        ("аррӏе.com", {"idn", "homoglyph"}),  # all-Cyrillic look-alike of "apple"
        ("pаypal.com", {"idn", "mixed_script"}),  # one Cyrillic 'а' among Latin
        ("xn--pypal-4ve.com", {"punycode", "idn", "mixed_script"}),  # same, as punycode
        ("https://www.аpple.com/", {"idn", "mixed_script"}),
    ],
)
def test_homoglyph_and_script_flags(raw, flags):
    s = p(raw)
    assert flags <= set(s.flags)
    assert s.host_unicode is not None


def test_legitimate_idn_has_no_spoofing_flags():
    assert not {"homoglyph", "mixed_script"} & set(p("bücher.example").flags)


def test_unicode_host_is_stored_as_punycode_with_display_form():
    s = p("pаypal.com")
    assert s.host.startswith("xn--") and s.host_unicode == "pаypal.com"


# Everything here must be rejected, and the error must not echo the input.
REJECT = [
    "", "   ", "\t\n",
    "a" * (MAX_INPUT + 1),
    "https://example.com/" + "a" * MAX_INPUT,
    # schemes
    "javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "file:///etc/passwd",
    "ftp://example.com/x", "gopher://example.com/", "ssh://example.com",
    # control / format / separator characters, backslashes
    "http://exa\x00mple.com/", "http://example.com/\r\nHost: evil", "http://exa mple.com", "example\u200b.com",
    "http://example.com\u202e/gpj.exe", "http://evil.com\\@good.com/", "http:\\\\evil.com",
    # malformed hosts
    "http://", "http:///path", "http://.com", "http://exa_mple.com/", "http://-bad.com/", "http://bad-.com/",
    "http://exa..mple.com/", "example", "example.123", "http://999.1.1.1/", "http://1.2.3.4.5/",
    "http://256.256.256.256/", "http://0x.1/", "http://08.1.1.1/", "http://[::1/", "http://[zzzz::1]/",
    "xn--zzzzzzzz.com", "xn--.com", "a." + "b" * 64 + ".com", ("a." * 130) + "com",
    # ports
    "http://example.com:0/", "http://example.com:99999/", "http://example.com:abc/",
    # emails
    "@example.com", "bob@", "bob@@example.com", "bob@example", "bob@[1.2.3.4]", "bob@1.2.3.4", "bob@localhost",
    ".bob@example.com", "bob.@example.com", "bo..b@example.com", '"bob smith"@example.com', "bób@example.com",
    "a" * 65 + "@example.com", "bob@" + "a" * 250 + ".com", "bob@example.com\r\nBcc: x@y.z",
    "bob@exa mple.com", "<bob@example.com>",
]


@pytest.mark.parametrize("raw", REJECT)
def test_rejected(raw):
    with pytest.raises(SubmissionError) as e:
        p(raw)
    msg = str(e.value)
    assert len(msg) < 60
    if len(raw) > 8:
        assert raw[:8] not in msg


@pytest.mark.parametrize("raw", [None, 123, b"example.com", ["example.com"]])
def test_non_string_rejected(raw):
    with pytest.raises(SubmissionError):
        parse_submission(raw)  # type: ignore[arg-type]


def test_limits_are_inclusive_at_boundary():
    assert p("a" * 63 + ".example.com").kind == "domain"  # 63-char label is fine
    assert p("c" * 64 + "@example.com").kind == "email"  # 64-char local part is fine
    with pytest.raises(SubmissionError):
        p("c" * 65 + "@example.com")


def test_url_value_never_keeps_credentials_or_fragment():
    s = p(f"https://admin:{SECRET}@example.com/x?y=1#token")
    assert SECRET not in s.value and "admin" not in s.value and "#" not in s.value
    assert SECRET not in s.model_dump_json()


# ---- privacy: emails are stored normalized only and redacted in logs/repr
def test_email_normalized_and_redacted():
    s = p("Alice.Smith+news@EXAMPLE.com")
    assert s.value == "alice.smith+news@example.com"
    assert s.redacted_email() == "a***@example.com"
    assert "alice" not in repr(s)
    fields = s.log_fields()
    assert "alice" not in str(fields) and fields["email"] == "a***@example.com"


def test_url_log_fields_exclude_path_query_credentials():
    s = p(f"https://u:{SECRET}@example.com/reset?token=abc123")
    text = str(s.log_fields())
    assert "abc123" not in text and SECRET not in text and "reset" not in text
    assert s.host in text


def test_submission_is_immutable():
    s = p("example.com")
    with pytest.raises(ValidationError):
        s.host = "other.com"  # type: ignore[misc]


def test_serialized_form_carries_ssrf_safe():
    assert p("8.8.8.8").model_dump()["ssrf_safe"] is True
    assert p("http://10.0.0.1/").model_dump()["ssrf_safe"] is False
