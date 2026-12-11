from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import (
    Enrichment,
    Feed,
    Indicator,
    IndicatorAttackMapping,
    IndicatorSource,
    IndicatorTag,
    Tag,
)
from app.services.scoring import ScoringInputs, compute_severity_score

TLP_RANK = {"clear": 0, "green": 1, "amber": 2, "red": 3}


def upsert_canonical_indicator(
    db: Session,
    normalized: Dict[str, Any],
    *,
    feed: Optional[Feed] = None,
    feed_slug: str = "manual",
    feed_name: str = "Manual Entry",
) -> Tuple[Indicator, bool]:
    """
    Deduplicate and upsert a normalized IOC into PostgreSQL.
    Returns (indicator, created_new_bool).
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    reported_at = normalized.get("reported_at") or now

    stmt = select(Indicator).where(
        Indicator.value == normalized["value"],
        Indicator.type == normalized["type"],
    )
    existing = db.execute(stmt).scalar_one_or_none()
    created = existing is None

    if existing is None:
        ttl_days = settings.default_ioc_ttl_days
        existing = Indicator(
            value=normalized["value"],
            type=normalized["type"],
            confidence=normalized["confidence"],
            tlp=normalized["tlp"],
            status="active",
            category=normalized["category"],
            country_code=normalized.get("country_code"),
            asn=normalized.get("asn"),
            ttl_days=ttl_days,
            expires_at=now + timedelta(days=ttl_days),
            first_seen=reported_at,
            last_seen=reported_at,
        )
        db.add(existing)
        db.flush()
    else:
        # Merge canonical fields safely
        existing.last_seen = max(
            existing.last_seen.replace(tzinfo=timezone.utc)
            if existing.last_seen.tzinfo is None
            else existing.last_seen,
            reported_at.replace(tzinfo=timezone.utc)
            if reported_at.tzinfo is None
            else reported_at,
        )
        if existing.status == "expired":
            existing.status = "active"
            existing.expires_at = now + timedelta(days=existing.ttl_days)
        # Escalate TLP to most restrictive handling marking observed
        incoming_tlp = normalized.get("tlp", "amber")
        if TLP_RANK.get(incoming_tlp, 0) > TLP_RANK.get(existing.tlp, 0):
            existing.tlp = incoming_tlp
        if not existing.country_code and normalized.get("country_code"):
            existing.country_code = normalized["country_code"]
        if not existing.asn and normalized.get("asn"):
            existing.asn = normalized["asn"]

    # Upsert per-source provenance (idempotent on indicator_id + feed_slug)
    src_stmt = select(IndicatorSource).where(
        IndicatorSource.indicator_id == existing.id,
        IndicatorSource.feed_slug == feed_slug,
    )
    src = db.execute(src_stmt).scalar_one_or_none()
    if src is None:
        src = IndicatorSource(
            indicator_id=existing.id,
            feed_id=feed.id if feed else None,
            feed_slug=feed_slug,
            feed_name=feed_name,
            source_confidence=normalized["confidence"],
            raw_reference=normalized.get("raw_reference"),
            reported_at=reported_at,
        )
        db.add(src)
    else:
        src.source_confidence = max(src.source_confidence, normalized["confidence"])
        src.reported_at = reported_at
        if normalized.get("raw_reference"):
            src.raw_reference = normalized["raw_reference"]

    # Attach tags
    for tag_name in normalized.get("tags", []):
        tag = db.execute(select(Tag).where(Tag.name == tag_name)).scalar_one_or_none()
        if tag is None:
            tag = Tag(name=tag_name)
            db.add(tag)
            db.flush()
        link = db.execute(
            select(IndicatorTag).where(
                IndicatorTag.indicator_id == existing.id, IndicatorTag.tag_id == tag.id
            )
        ).scalar_one_or_none()
        if link is None:
            db.add(IndicatorTag(indicator_id=existing.id, tag_id=tag.id))

    # Attach MITRE ATT&CK techniques
    for tech_id in normalized.get("attack_techniques", []):
        mapping = db.execute(
            select(IndicatorAttackMapping).where(
                IndicatorAttackMapping.indicator_id == existing.id,
                IndicatorAttackMapping.technique_id == tech_id,
            )
        ).scalar_one_or_none()
        if mapping is None:
            db.add(IndicatorAttackMapping(indicator_id=existing.id, technique_id=tech_id))

    db.flush()
    recalculate_indicator_score(db, existing)
    return existing, created


def recalculate_indicator_score(db: Session, indicator: Indicator) -> int:
    """Recompute and persist severity_score, confidence, and breakdown for an indicator."""
    sources = db.execute(
        select(IndicatorSource.source_confidence).where(
            IndicatorSource.indicator_id == indicator.id
        )
    ).scalars().all()

    enrichments = db.execute(
        select(Enrichment.verdict, Enrichment.confidence).where(
            Enrichment.indicator_id == indicator.id
        )
    ).all()

    attack_count = len(
        db.execute(
            select(IndicatorAttackMapping.id).where(
                IndicatorAttackMapping.indicator_id == indicator.id
            )
        ).scalars().all()
    )

    score, agg_conf, breakdown = compute_severity_score(
        ScoringInputs(
            source_confidences=list(sources) or [indicator.confidence],
            enrichment_verdicts=[(v, c) for v, c in enrichments],
            sightings_count=indicator.sightings_count,
            last_seen=indicator.last_seen,
            category=indicator.category,
            attack_technique_count=attack_count,
            status=indicator.status,
            is_cisa_kev=(indicator.type == "cve" and indicator.category == "kev"),
        )
    )
    indicator.severity_score = score
    indicator.confidence = agg_conf
    indicator.score_breakdown = breakdown
    return score
