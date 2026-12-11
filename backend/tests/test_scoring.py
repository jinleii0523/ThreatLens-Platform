from datetime import datetime, timedelta, timezone
import pytest

from app.services.scoring import ScoringInputs, compute_severity_score, severity_label_for_score


@pytest.mark.parametrize(
    "inputs,expected_min,expected_max,expected_label",
    [
        # High-confidence multi-feed C2 with internal sightings -> Critical (>= 80)
        (
            ScoringInputs(
                source_confidences=[92, 88, 90],
                enrichment_verdicts=[("malicious", 95)],
                sightings_count=3,
                category="c2",
                attack_technique_count=2,
            ),
            85,
            100,
            "critical",
        ),
        # Single feed phishing domain, no sightings -> High (60-79)
        (
            ScoringInputs(
                source_confidences=[85],
                enrichment_verdicts=[("malicious", 75)],
                sightings_count=0,
                category="phishing",
                attack_technique_count=1,
            ),
            55,
            78,
            "high",
        ),
        # CISA KEV CVE -> Critical/High
        (
            ScoringInputs(
                source_confidences=[98],
                enrichment_verdicts=[("malicious", 95)],
                sightings_count=1,
                category="kev",
                attack_technique_count=2,
                is_cisa_kev=True,
            ),
            78,
            100,
            "critical",
        ),
        # GreyNoise RIOT benign infrastructure -> Low (< 35)
        (
            ScoringInputs(
                source_confidences=[40],
                enrichment_verdicts=[("benign", 100)],
                sightings_count=0,
                category="scanner",
            ),
            0,
            25,
            "low",
        ),
        # Whitelisted indicator -> Always 0
        (
            ScoringInputs(
                source_confidences=[95],
                enrichment_verdicts=[("malicious", 95)],
                sightings_count=10,
                status="whitelisted",
            ),
            0,
            0,
            "low",
        ),
    ],
)
def test_table_driven_severity_scoring(inputs, expected_min, expected_max, expected_label):
    now = datetime(2026, 7, 1, 12, 0, tzinfo=timezone.utc)
    inputs.last_seen = inputs.last_seen or now
    score, agg_conf, breakdown = compute_severity_score(inputs, now=now)
    assert expected_min <= score <= expected_max
    assert 0 <= agg_conf <= 100
    assert breakdown["final_score"] == score
    assert severity_label_for_score(score) == expected_label


def test_scoring_is_deterministic_and_recency_decays():
    now = datetime(2026, 7, 1, 12, 0, tzinfo=timezone.utc)
    fresh = ScoringInputs(source_confidences=[80], enrichment_verdicts=[], last_seen=now)
    stale = ScoringInputs(
        source_confidences=[80],
        enrichment_verdicts=[],
        last_seen=now - timedelta(days=30),
    )
    fresh_score, _, _ = compute_severity_score(fresh, now=now)
    stale_score, _, _ = compute_severity_score(stale, now=now)
    assert fresh_score > stale_score
    assert compute_severity_score(fresh, now=now)[0] == fresh_score
