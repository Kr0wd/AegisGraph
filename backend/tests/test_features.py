import json
import math

import pytest
from pydantic import ValidationError

from app.evidence import EvidenceItem
from app.features import SOURCE, VERSION, extract_features
from app.features.domain import final_label, is_ip_host, subdomain_depth_naive
from app.features.lexical import digit_ratio, entropy
from app.ingest.submission import parse_submission

SECRET = "hunter2"


def feats(raw: str) -> dict:
    return {i.name: i.value for i in extract_features(parse_submission(raw))}


# ---- pure helpers, hand-computed expectations
@pytest.mark.parametrize(
    "text,expected",
    [("", 0.0), ("aaaa", 0.0), ("abcd", 2.0), ("abab", 1.0), ("abcdefgh", 3.0)],
)
def test_entropy(text, expected):
    assert entropy(text) == expected
    assert math.copysign(1.0, entropy(text)) == 1.0  # never -0.0


def test_entropy_uneven_distribution():
    # a:2 b:1 c:1 over 4 symbols -> 0.5*1 + 2*(0.25*2) = 1.5 bits
    assert entropy("aabc") == 1.5


@pytest.mark.parametrize("text,expected", [("", 0.0), ("abc", 0.0), ("a1", 0.5), ("123", 1.0)])
def test_digit_ratio(text, expected):
    assert digit_ratio(text) == expected


@pytest.mark.parametrize(
    "host,depth,final",
    [
        ("example.com", 0, "com"),
        ("a.example.com", 1, "com"),
        ("a.b.c.d.example.com", 4, "com"),
        ("example.co.uk", 1, "uk"),  # naive on purpose: co.uk is a suffix, which we cannot know without a list
        ("localhost", 0, "localhost"),
        ("xn--bcher-kva.example", 0, "example"),
    ],
)
def test_domain_helpers(host, depth, final):
    assert (subdomain_depth_naive(host), final_label(host)) == (depth, final)


@pytest.mark.parametrize(
    "host,expected", [("8.8.8.8", True), ("::1", True), ("example.com", False), ("1e100.net", False)]
)
def test_is_ip_host(host, expected):
    assert is_ip_host(host) is expected


# ---- extraction
def test_domain_features_exact():
    assert feats("ab.cd") == {
        "host_class": "public", "host_is_ip": False, "host_length": 5,
        "host_label_count": 2, "subdomain_depth_naive": 0, "final_label": "cd",
        "host_entropy_bits": 2.0, "host_digit_ratio": 0.0, "host_hyphen_count": 0,
        "flag_punycode": False, "flag_idn": False, "flag_mixed_script": False, "flag_homoglyph": False,
        "flag_obfuscated_ip": False, "flag_userinfo": False, "flag_defanged": False,
    }


def test_digits_hyphens_and_depth():
    f = feats("a1b2.x-y.example.com")
    assert f["host_hyphen_count"] == 1 and f["subdomain_depth_naive"] == 2 and f["host_label_count"] == 4
    assert f["host_digit_ratio"] == round(2 / 17, 4)  # flat host "a1b2x-yexamplecom": 2 digits of 17 chars


def test_url_length_features_exact():
    f = feats("https://example.com/ab/c?x=1#frag")  # stored as https://example.com/ab/c?x=1
    assert (f["url_length"], f["url_path_length"], f["url_query_length"]) == (28, 5, 3)


def test_non_url_has_no_url_features():
    assert not [k for k in feats("example.com") if k.startswith("url_")]
    assert not [k for k in feats("bob@example.com") if k.startswith("url_")]


def test_ip_host_omits_label_measures():
    for raw in ("8.8.8.8", "http://127.0.0.1/", "2001:4860:4860::8888", "http://[::1]/"):
        f = feats(raw)
        assert f["host_is_ip"] is True
        for name in ("final_label", "host_label_count", "subdomain_depth_naive", "host_entropy_bits"):
            assert name not in f


def test_obfuscated_ip_and_security_flags():
    assert feats("http://2130706433/")["flag_obfuscated_ip"] is True
    assert feats("https://paypal.com@evil.example/")["flag_userinfo"] is True
    assert feats("hxxp://evil[.]example/")["flag_defanged"] is True


def test_punycode_and_homoglyph_flags():
    f = feats("xn--pypal-4ve.com")
    assert f["flag_punycode"] and f["flag_idn"] and f["flag_mixed_script"]
    assert feats("bücher.example")["flag_idn"] is True and feats("bücher.example")["flag_mixed_script"] is False
    assert feats("аррӏе.com")["flag_homoglyph"] is True


def test_ssrf_class_is_carried_as_an_observation():
    assert feats("http://10.0.0.1/")["host_class"] == "private"


def test_max_length_host_is_handled():
    host = ".".join(["a" * 63] * 3 + ["b" * 60])
    f = feats(host)
    assert f["host_length"] == len(host) and f["host_label_count"] == 4


# ---- evidence invariants
CORPUS = [
    "example.com", "https://a.b.example.com/x?y=1", "http://127.0.0.1:8080/", "8.8.8.8", "bob@example.com",
    "hxxps://evil[.]test/", "pаypal.com", "xn--bcher-kva.example", "http://[::1]/", "http://2130706433/",
]


@pytest.mark.parametrize("raw", CORPUS)
def test_every_item_is_a_versioned_observation(raw):
    items = extract_features(parse_submission(raw))
    assert items
    assert {i.kind for i in items} == {"observation"}  # a measurement can never be intel or a prediction
    assert {(i.source, i.version) for i in items} == {(SOURCE, VERSION)}
    names = [i.name for i in items]
    assert len(names) == len(set(names))
    json.dumps([i.model_dump() for i in items])  # serializable


@pytest.mark.parametrize("raw", CORPUS)
def test_deterministic(raw):
    sub = parse_submission(raw)
    assert extract_features(sub) == extract_features(sub) == extract_features(parse_submission(raw))


def test_no_tld_or_brand_claims():
    names = {i.name for raw in CORPUS for i in extract_features(parse_submission(raw))}
    assert not [n for n in names if "tld" in n or "brand" in n or "suffix" in n or "registrable" in n]
    assert "final_label" in names and "subdomain_depth_naive" in names  # named for what they are


def test_bool_values_stay_bool():
    items = extract_features(parse_submission("example.com"))
    assert all(type(i.value) is bool for i in items if i.name.startswith("flag_"))


# ---- privacy
def test_email_local_part_never_appears():
    items = extract_features(parse_submission("Alice.Smith+news@example.com"))
    blob = json.dumps([i.model_dump() for i in items]).lower()
    assert "alice" not in blob and "smith" not in blob and "news" not in blob
    assert next(i for i in items if i.name == "host_length").value == len("example.com")


def test_url_credentials_path_and_query_text_never_appear():
    sub = parse_submission(f"https://admin:{SECRET}@example.com/reset-token/abc123?session=xyz789#f")
    blob = json.dumps([i.model_dump() for i in extract_features(sub)])
    for leaked in (SECRET, "admin", "reset", "abc123", "session", "xyz789"):
        assert leaked not in blob


# ---- evidence model
def test_evidence_item_is_frozen_and_validates_kind():
    item = EvidenceItem(kind="observation", name="n", value=True, source="s", version="v")
    assert item.value is True
    with pytest.raises(ValidationError):
        item.name = "other"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        EvidenceItem(kind="certainly_malicious", name="n", value=1, source="s", version="v")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        EvidenceItem(kind="observation", name="n", value=["x"], source="s", version="v")  # type: ignore[arg-type]


@pytest.mark.parametrize("kind", ["verified_intel", "observation", "model_prediction", "knowledge", "llm_inference"])
def test_all_plan_kinds_exist(kind):
    assert EvidenceItem(kind=kind, name="n", value=1, source="s", version="v").kind == kind
