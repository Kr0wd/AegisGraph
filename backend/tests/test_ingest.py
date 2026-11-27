from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ingest.parser import load_feed, parse_feed
from app.models import CVE, Domain, FileHash, IPAddress, ThreatActor

SAMPLE = Path(__file__).resolve().parents[2] / "data" / "samples" / "sample_feed.json"


def test_normalization():
    assert IPAddress(value=" 2001:DB8::1 ").value == "2001:db8::1"
    assert Domain(value="Example.COM.").value == "example.com"
    assert CVE(value="cve-2021-44228").value == "CVE-2021-44228"
    h = FileHash(value="D41D8CD98F00B204E9800998ECF8427E")
    assert (h.value, h.algorithm) == ("d41d8cd98f00b204e9800998ecf8427e", "md5")
    assert ThreatActor(value=" X ", aliases=["b", " a", "a", ""]).aliases == ["a", "b"]


@pytest.mark.parametrize(
    "model,value",
    [
        (IPAddress, "999.1.1.1"),
        (Domain, "not a domain"),
        (Domain, "localhost"),
        (FileHash, "xyz"),
        (FileHash, "g" * 32),
        (CVE, "CVE-21-1"),
        (ThreatActor, "   "),
    ],
)
def test_invalid_values(model, value):
    with pytest.raises(ValidationError):
        model(value=value)


def test_hash_algorithm_mismatch():
    with pytest.raises(ValidationError):
        FileHash(value="a" * 32, algorithm="sha256")


def test_parse_feed_separates_errors():
    ok, errors = parse_feed(
        [{"type": "ip", "value": "1.1.1.1"}, {"type": "ip", "value": "bad"}, {"type": "nope", "value": "x"}]
    )
    assert len(ok) == 1 and ok[0].value == "1.1.1.1"
    assert [e["index"] for e in errors] == [1, 2]


def test_load_sample_feed():
    ok, errors = load_feed(SAMPLE)
    assert len(ok) == 6
    assert [e["index"] for e in errors] == [6, 7, 8, 9, 10]
