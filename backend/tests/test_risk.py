"""Risk engine (PLAN-v2 phase 9). Pure functions over evidence: no network, database or model.

All evidence below is a SYNTHETIC fixture. The scoring values under test are an interim, uncalibrated policy chosen by
the project owner; these tests pin the rules and the safety properties, not their accuracy against real threats.
"""

import json
import random

import pytest
from pydantic import ValidationError

from app.evidence import EvidenceItem
from app.risk import RULES_VERSION, RiskAssessment, assess
from app.risk.engine import RULES

KINDS = ("verified_intel", "observation", "model_prediction", "knowledge", "llm_inference")


def intel(source, listed, **facts):
    out = [EvidenceItem(kind="verified_intel", name="listed", value=listed, source=source, version="t1")]
    out += [EvidenceItem(kind="verified_intel", name=k, value=v, source=source, version="t1") for k, v in facts.items()]
    return out


def down(source, reason="timeout"):
    return [EvidenceItem(kind="observation", name="intel_unavailable", value=reason, source=source, version="t1")]


def abuse(score):
    return intel("abuseipdb", True, abuse_confidence_score=score, total_reports=5)


def other(kind, n=1):
    return [EvidenceItem(kind=kind, name=f"x{i}", value="v", source="s", version="1") for i in range(n)]


# ---- rules and thresholds ------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("evidence", "rule", "points", "verdict", "level"), [
    (intel("urlhaus", True), "R1", 70, "reported_malicious", "high"),
    (abuse(100), "R2", 70, "reported_malicious", "high"),
    (abuse(75), "R2", 70, "reported_malicious", "high"),
    (abuse(74), "R3", 35, "suspicious", "medium"),
    (abuse(25), "R3", 35, "suspicious", "medium"),
    (abuse(24), "R4", 10, "unknown", "low"),
    (abuse(1), "R4", 10, "unknown", "low"),
    (abuse(2), "R4", 10, "unknown", "low"),
])
def test_each_rule_and_its_boundaries(evidence, rule, points, verdict, level):
    r = assess(evidence)
    (c,) = r.contributions
    assert (c.rule, c.points, r.score, r.verdict, r.level) == (rule, points, points, verdict, level)
    assert c.evidence_ids and all(i.startswith("E") for i in c.evidence_ids)


def test_two_providers_add_the_corroboration_bonus_and_the_score_caps_at_100():
    r = assess(intel("urlhaus", True) + abuse(80))
    assert {c.rule for c in r.contributions} == {"R1", "R2", "R5"}
    assert sum(c.points for c in r.contributions) == 155  # 70 + 70 + 15; only the score is capped
    assert r.score == 100 and r.verdict == "reported_malicious" and r.confidence == "high" and not r.conflicting


def test_a_weak_listing_plus_a_second_provider_gets_exactly_the_documented_bonus():
    r = assess(intel("urlhaus", True) + abuse(30))
    assert {c.rule: c.points for c in r.contributions} == {"R1": 70, "R3": 35, "R5": 15} and r.score == 100


def test_the_rules_table_has_the_documented_values():
    assert [(r.id, r.provider, r.min_score, r.points) for r in RULES] == [
        ("R1", "urlhaus", None, 70), ("R2", "abuseipdb", 75, 70), ("R3", "abuseipdb", 25, 35), ("R4", "abuseipdb", 1, 10)]
    assert RULES_VERSION == "risk-v1"


# ---- absence, outages, conflicts -----------------------------------------------------------------------------------
def test_not_listed_is_no_listing_found_never_safe():
    r = assess(intel("urlhaus", False))
    assert (r.verdict, r.level, r.score, r.confidence) == ("no_listing_found", "unknown", 0, "low")
    assert "harmless" in r.summary and "safe" not in r.model_dump_json().lower()


def test_no_evidence_or_only_features_is_unknown():
    for ev in ([], other("observation", 5)):
        r = assess(ev)
        assert (r.verdict, r.level, r.score, r.confidence) == ("unknown", "unknown", 0, "none")


def test_an_unavailable_provider_is_unknown_not_safe_and_is_named():
    r = assess(down("urlhaus", "no_key"))
    assert r.verdict == "unknown" and r.not_checked == {"urlhaus": "no_key"}


def test_one_missing_source_blocks_no_listing_found():
    r = assess(intel("urlhaus", False) + down("abuseipdb"))
    assert r.verdict == "unknown" and r.not_checked == {"abuseipdb": "timeout"}


def test_an_outage_never_cancels_a_listing():
    r = assess(intel("urlhaus", True) + down("abuseipdb"))
    assert r.verdict == "reported_malicious" and r.not_checked == {"abuseipdb": "timeout"} and r.confidence == "medium"


def test_a_not_listed_never_cancels_a_listing_and_marks_the_conflict():
    r = assess(intel("urlhaus", True) + intel("abuseipdb", False))
    assert r.verdict == "reported_malicious" and r.conflicting and r.confidence == "medium" and "Conflict" in r.summary
    assert [c.provider for c in r.contributions] == ["urlhaus"]


def test_a_weak_listing_alone_is_unknown_with_a_low_level():
    r = assess(abuse(10))
    assert (r.verdict, r.level, r.confidence) == ("unknown", "low", "low")


# ---- malformed, unrated and duplicate evidence ---------------------------------------------------------------------
@pytest.mark.parametrize("evidence", [
    [EvidenceItem(kind="verified_intel", name="listed", value=1, source="urlhaus", version="t")],  # an int is not a bool
    [EvidenceItem(kind="verified_intel", name="listed", value="true", source="urlhaus", version="t")],
    [EvidenceItem(kind="verified_intel", name="raw_sha256", value="0" * 64, source="urlhaus", version="t")],  # no `listed`
    intel("abuseipdb", True),  # listed with no score
    intel("abuseipdb", True, abuse_confidence_score=0),  # listed means a score above 0
    intel("abuseipdb", True, abuse_confidence_score=101),
    intel("abuseipdb", True, abuse_confidence_score=-5),
    intel("abuseipdb", True, abuse_confidence_score=True),  # a bool is not a score
    intel("abuseipdb", True, abuse_confidence_score="90"),  # text is not a score
    intel("abuseipdb", True, abuse_confidence_score=50.5),
    intel("urlhaus", True) + down("urlhaus"),  # both an answer and an outage
])
def test_malformed_evidence_is_not_checked_and_scores_nothing(evidence):
    r = assess(evidence)
    assert r.score == 0 and r.verdict == "unknown" and list(r.not_checked.values()) == ["malformed"] and r.contributions == []


def test_a_provider_without_a_rule_is_unrated_even_when_it_lists():
    r = assess(intel("mystery", True) + intel("urlhaus", False))
    assert r.score == 0 and r.verdict == "unknown" and r.not_checked == {"mystery": "unrated"}


def test_identical_duplicates_count_once_and_conflicting_duplicates_are_malformed():
    once = assess(intel("urlhaus", True) + intel("urlhaus", True))
    assert once.score == 70 and [c.rule for c in once.contributions] == ["R1"]
    clash = assess(intel("urlhaus", True) + intel("urlhaus", False))
    assert clash.score == 0 and clash.not_checked == {"urlhaus": "malformed"}
    scores = assess(abuse(90) + intel("abuseipdb", True, abuse_confidence_score=30))
    assert scores.score == 0 and scores.not_checked == {"abuseipdb": "malformed"}


# ---- evidence separation -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["observation", "model_prediction", "knowledge", "llm_inference"])
def test_other_kinds_never_add_points_even_with_scary_values(kind):
    items = [EvidenceItem(kind=kind, name=n, value=v, source="aegis", version="1")
             for n, v in [("listed", True), ("abuse_confidence_score", 100), ("malicious", True), ("score", 99)]]
    r = assess(items)
    assert r.score == 0 and r.verdict == "unknown" and r.considered == {kind: 4}


def test_a_lookalike_of_another_kind_claiming_a_provider_source_is_ignored():
    fake = EvidenceItem(kind="llm_inference", name="listed", value=True, source="urlhaus", version="1")
    assert assess([fake]).verdict == "unknown"


def test_evidence_ids_point_at_the_listing_items_and_attribution_is_kept():
    ev = other("observation", 3) + intel("urlhaus", True)
    r = assess(ev)
    (c,) = r.contributions
    assert c.provider == "urlhaus" and c.evidence_ids == ["E4"] and ev[3].name == "listed"
    assert r.considered == {"observation": 3}


# ---- determinism and properties ------------------------------------------------------------------------------------
def test_same_input_same_output_and_order_does_not_change_the_verdict():
    ev = intel("urlhaus", True) + abuse(30) + down("other") + other("knowledge", 2)
    assert assess(ev) == assess(list(ev))
    a, b = assess(ev), assess(random.Random(1).sample(ev, len(ev)))
    assert (a.score, a.verdict, a.level, a.confidence, a.not_checked) == (b.score, b.verdict, b.level, b.confidence, b.not_checked)


def random_evidence(rng):
    out = []
    for _ in range(rng.randint(0, 8)):
        out.append(EvidenceItem(
            kind=rng.choice(KINDS),
            name=rng.choice(["listed", "abuse_confidence_score", "intel_unavailable", "raw_sha256", "threat", "x"]),
            value=rng.choice([True, False, 0, 1, 24, 25, 74, 75, 100, 101, -1, 50.5, "", "no_key", "true"]),
            source=rng.choice(["urlhaus", "abuseipdb", "mystery", "aegis.features"]), version="1"))
    return out


def test_property_never_safe_and_flagged_only_with_verified_intel():
    rng = random.Random(20261129)
    for _ in range(3000):
        ev = random_evidence(rng)
        r = assess(ev)
        dumped = json.dumps(r.model_dump(mode="json")).lower()
        assert r.verdict in ("reported_malicious", "suspicious", "no_listing_found", "unknown")
        assert r.level in ("high", "medium", "low", "unknown") and 0 <= r.score <= 100
        assert '"safe"' not in dumped and "benign" not in dumped
        if not [e for e in ev if e.kind == "verified_intel"]:
            assert r.score == 0 and r.verdict == "unknown" and r.contributions == []
        if r.verdict in ("reported_malicious", "suspicious"):
            assert any(c.provider for c in r.contributions)
            assert all(ev[int(i[1:]) - 1].kind == "verified_intel" for c in r.contributions for i in c.evidence_ids)
        if r.not_checked:
            assert r.verdict != "no_listing_found"
        assert r.score == min(100, sum(c.points for c in r.contributions))
        assert assess(ev) == r  # deterministic


def test_property_prediction_knowledge_and_narrative_alone_never_flag_anything():
    rng = random.Random(7)
    for _ in range(500):
        ev = [EvidenceItem(kind=rng.choice(["model_prediction", "knowledge", "llm_inference", "observation"]),
                           name=rng.choice(["listed", "malicious", "score"]), value=rng.choice([True, 100, 99.9, "malicious"]),
                           source=rng.choice(["urlhaus", "abuseipdb"]), version="1") for _ in range(rng.randint(1, 6))]
        r = assess(ev)
        assert r.verdict == "unknown" and r.score == 0 and r.level == "unknown"


def test_the_assessment_is_immutable_and_has_no_safe_value():
    r = assess(intel("urlhaus", True))
    with pytest.raises(ValidationError):
        r.score = 0
    base = {"score": 1, "confidence": "none", "conflicting": False, "summary": "", "contributions": [], "not_checked": {},
            "considered": {}}
    with pytest.raises(ValidationError):
        RiskAssessment(level="safe", verdict="unknown", **base)
    with pytest.raises(ValidationError):
        RiskAssessment(level="low", verdict="safe", **base)
