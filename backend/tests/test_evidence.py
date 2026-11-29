"""EvidenceItem value typing (regression for a bug found in phase 9).

The value used to be a lax `bool | int | float | str` union, which turned the ints 0 and 1 into False and True, 1.0 into
True and the text "90" or "true" into an int or bool. An AbuseIPDB score of 0 or 1 therefore changed type silently. The
value now keeps exactly the type it was given. All data below is a SYNTHETIC fixture.
"""

import json
import math

import pytest
from pydantic import SecretStr, ValidationError

from app.evidence import EvidenceItem
from app.ingest.submission import parse_submission
from app.intel import AbuseIPDB
from app.intel.base import BadResponse, IntelResult
from app.risk import assess


def item(value):
    return EvidenceItem(kind="observation", name="n", value=value, source="s", version="1")


@pytest.mark.parametrize("value", [True, False, 0, 1, 2, 24, 100, -1, 0.0, 1.0, 0.5, 2.5, "", "0", "1", "90", "true", "false", "1.5"])
def test_every_accepted_value_keeps_its_exact_type_and_value(value):
    got = item(value).value
    assert got == value and type(got) is type(value)


@pytest.mark.parametrize("value", [True, False, 0, 1, 1.0, "1", "true"])
def test_types_survive_a_json_round_trip(value):
    dumped = item(value).model_dump_json()
    assert type(EvidenceItem.model_validate_json(dumped).value) is type(value)
    assert type(EvidenceItem.model_validate(json.loads(dumped)).value) is type(value)


@pytest.mark.parametrize("value", [None, [], [1], {}, {"a": 1}, b"1", object(), (1,), set()])
def test_values_of_other_types_are_rejected(value):
    with pytest.raises(ValidationError):
        item(value)


def test_the_other_fields_are_still_validated():
    with pytest.raises(ValidationError):
        EvidenceItem(kind="safe", name="n", value=1, source="s", version="1")
    with pytest.raises(ValidationError):
        EvidenceItem(kind="observation", name="x" * 65, value=1, source="s", version="1")
    assert item(math.inf).value == math.inf  # unchanged: floats were never range-checked here


# ---- AbuseIPDB scores through the real provider parser, evidence model and risk engine -----------------------------
EXPECT = {  # score -> (provider status, rule, points, verdict, level)
    0: ("not_listed", None, 0, "no_listing_found", "unknown"),
    1: ("listed", "R4", 10, "unknown", "low"),
    24: ("listed", "R4", 10, "unknown", "low"),
    25: ("listed", "R3", 35, "suspicious", "medium"),
    74: ("listed", "R3", 35, "suspicious", "medium"),
    75: ("listed", "R2", 70, "reported_malicious", "high"),
    100: ("listed", "R2", 70, "reported_malicious", "high"),
}


def provider():
    return AbuseIPDB(SecretStr("k" * 20))


@pytest.mark.parametrize("score", sorted(EXPECT))
def test_abuseipdb_scores_stay_integers_and_reach_the_right_verdict(score):
    status, rule, points, verdict, level = EXPECT[score]
    sub = parse_submission("203.0.113.9")
    got, facts = provider().parse(sub, {"data": {"abuseConfidenceScore": score, "totalReports": 3}})
    assert got == status and facts["abuse_confidence_score"] == score and type(facts["abuse_confidence_score"]) is int

    items = IntelResult(provider="abuseipdb", version="v2", status=got, facts=facts, raw_sha256="0" * 64).to_evidence()
    by_name = {i.name: i.value for i in items}
    assert by_name["listed"] is (status == "listed") and type(by_name["abuse_confidence_score"]) is int

    r = assess(items)
    assert (r.verdict, r.level, r.score, r.not_checked) == (verdict, level, points, {})
    assert [c.rule for c in r.contributions] == ([rule] if rule else [])


@pytest.mark.parametrize("bad", [101, -1, "50", "0", True, False, 50.5, None, [50]])
def test_a_malformed_provider_score_is_still_refused_by_the_parser(bad):
    with pytest.raises(BadResponse):
        provider().parse(parse_submission("203.0.113.9"), {"data": {"abuseConfidenceScore": bad, "totalReports": 1}})


@pytest.mark.parametrize("bad", [True, False, "90", 50.5, 0, 101, -1])
def test_a_malformed_score_in_stored_evidence_is_not_checked_and_never_scores(bad):
    listed = EvidenceItem(kind="verified_intel", name="listed", value=True, source="abuseipdb", version="v2")
    score = EvidenceItem(kind="verified_intel", name="abuse_confidence_score", value=bad, source="abuseipdb", version="v2")
    r = assess([listed, score])
    assert r.score == 0 and r.verdict == "unknown" and r.not_checked == {"abuseipdb": "malformed"}
