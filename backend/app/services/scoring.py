import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


def severity_label_for_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


@dataclass
class ScoringInputs:
    """Explicit inputs to the ThreatLens 0-100 Severity Scoring Engine."""

    source_confidences: List[int]
    enrichment_verdicts: List[Tuple[str, int]]  # (verdict: malicious|suspicious|benign, confidence)
    sightings_count: int = 0
    last_seen: Optional[datetime] = None
    category: str = "malware"
    attack_technique_count: int = 0
    status: str = "active"
    is_cisa_kev: bool = False


def compute_severity_score(
    inputs: ScoringInputs, now: Optional[datetime] = None
) -> Tuple[int, int, Dict[str, Any]]:
    """
    Compute a deterministic, reproducible 0-100 severity score and aggregate confidence.

    Weights (total 100):
      1. Source Reputation & Corroboration: max 35 pts
      2. Enrichment Verdicts: max 25 pts (benign/RIOT noise applies negative offset)
      3. Internal Sightings (Correlation): max 20 pts
      4. Recency / Freshness: max 10 pts
      5. Category / ATT&CK / KEV Criticality: max 10 pts
    """
    if inputs.status == "whitelisted":
        return (
            0,
            100,
            {
                "model_version": "1.0",
                "source_reputation": 0,
                "enrichment_verdict": 0,
                "internal_sightings": 0,
                "recency": 0,
                "criticality": 0,
                "final_score": 0,
                "reason": "Indicator is whitelisted",
            },
        )

    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    # 1. Source Reputation & Corroboration (0 - 35)
    valid_confs = [max(0, min(100, c)) for c in inputs.source_confidences]
    avg_conf = sum(valid_confs) / len(valid_confs) if valid_confs else 50.0
    corroboration_bonus = min(8.0, max(0, len(valid_confs) - 1) * 4.0)
    source_pts = min(35.0, (avg_conf / 100.0) * 27.0 + corroboration_bonus)

    # 2. Enrichment Verdict Score (0 - 25, or benign reduction)
    enrichment_pts = 0.0
    benign_penalty = 0.0
    for verdict, conf in inputs.enrichment_verdicts:
        v = verdict.lower()
        c = max(0, min(100, conf))
        if v == "malicious":
            enrichment_pts = max(enrichment_pts, (c / 100.0) * 25.0)
        elif v == "suspicious":
            enrichment_pts = max(enrichment_pts, (c / 100.0) * 16.0)
        elif v == "benign":
            benign_penalty = max(benign_penalty, (c / 100.0) * 15.0)

    # 3. Internal Sightings (0 - 20)
    sightings = max(0, inputs.sightings_count)
    if sightings == 0:
        sightings_pts = 0.0
    elif sightings == 1:
        sightings_pts = 10.0
    elif sightings <= 4:
        sightings_pts = 15.0
    else:
        sightings_pts = min(20.0, 15.0 + math.log2(sightings - 2) * 2.5)

    # 4. Recency / Freshness (0 - 10)
    recency_pts = 10.0
    if inputs.last_seen is not None:
        last_seen = inputs.last_seen
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        age_hours = max(0.0, (ref_now - last_seen).total_seconds() / 3600.0)
        if age_hours <= 24:
            recency_pts = 10.0
        elif age_hours >= 720:  # 30 days
            recency_pts = 1.0
        else:
            recency_pts = max(1.0, 10.0 * (1.0 - (age_hours - 24.0) / (720.0 - 24.0)))

    # 5. Category & ATT&CK / KEV Criticality (0 - 10)
    cat = (inputs.category or "malware").lower()
    cat_weights = {
        "ransomware": 9.0,
        "c2": 9.0,
        "apt": 9.0,
        "kev": 10.0,
        "exploit": 8.5,
        "phishing": 7.5,
        "botnet": 8.0,
        "malware": 7.0,
        "trojan": 7.5,
        "scanner": 4.0,
        "spam": 3.0,
    }
    base_cat = cat_weights.get(cat, 6.0)
    if inputs.is_cisa_kev:
        base_cat = 10.0
    attack_bonus = min(2.0, inputs.attack_technique_count * 1.0)
    criticality_pts = min(10.0, base_cat + attack_bonus)

    raw_total = source_pts + enrichment_pts + sightings_pts + recency_pts + criticality_pts - benign_penalty
    if inputs.status == "expired":
        raw_total *= 0.4

    final_score = int(round(max(0.0, min(100.0, raw_total))))
    aggregate_confidence = int(
        round(max(0.0, min(100.0, avg_conf + min(15.0, max(0, len(valid_confs) - 1) * 7.5))))
    )

    breakdown = {
        "model_version": "1.0",
        "source_reputation": round(source_pts, 2),
        "enrichment_verdict": round(enrichment_pts, 2),
        "benign_offset": round(-benign_penalty, 2),
        "internal_sightings": round(sightings_pts, 2),
        "recency": round(recency_pts, 2),
        "criticality": round(criticality_pts, 2),
        "source_count": len(valid_confs),
        "sightings_count": sightings,
        "final_score": final_score,
        "severity_label": severity_label_for_score(final_score),
    }
    return final_score, aggregate_confidence, breakdown
