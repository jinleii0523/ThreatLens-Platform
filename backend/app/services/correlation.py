from typing import Any, Dict, List

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    Incident,
    IncidentIndicator,
    IncidentTimeline,
    Indicator,
    SecurityEvent,
)
from app.services.ingestion.dedup import recalculate_indicator_score


def correlate_indicator_with_events(db: Session, indicator: Indicator) -> List[SecurityEvent]:
    """Match an indicator against internal security_events and auto-populate linked incident timelines."""
    val = indicator.value
    conditions = []
    if indicator.type == "ip":
        conditions.extend([SecurityEvent.src_ip == val, SecurityEvent.dst_ip == val])
    elif indicator.type == "domain":
        conditions.append(SecurityEvent.domain == val)
    elif indicator.type == "url":
        conditions.append(SecurityEvent.url == val)
    elif indicator.type in ("hash_md5", "hash_sha1", "hash_sha256"):
        conditions.append(SecurityEvent.file_hash == val)

    if not conditions:
        return []

    matches = list(db.execute(select(SecurityEvent).where(or_(*conditions))).scalars().all())
    if matches:
        indicator.sightings_count = len(matches)
        recalculate_indicator_score(db, indicator)

        # Auto-populate timeline on any linked non-closed incidents
        linked_inc_ids = (
            db.execute(
                select(IncidentIndicator.incident_id).where(
                    IncidentIndicator.indicator_id == indicator.id
                )
            )
            .scalars()
            .all()
        )
        for inc_id in linked_inc_ids:
            inc = db.get(Incident, inc_id)
            if inc and inc.status != "closed":
                summary = (
                    f"Correlated {len(matches)} internal sighting(s) for {indicator.type.upper()} {indicator.value}"
                )
                existing_tl = db.execute(
                    select(IncidentTimeline).where(
                        IncidentTimeline.incident_id == inc.id,
                        IncidentTimeline.summary == summary,
                    )
                ).scalar_one_or_none()
                if existing_tl is None:
                    tl = IncidentTimeline(
                        incident_id=inc.id,
                        event_type="correlation_match",
                        summary=summary,
                        details={
                            "indicator_id": indicator.id,
                            "assets": sorted({m.asset_name for m in matches}),
                            "sightings_count": len(matches),
                        },
                        source="correlation_engine",
                    )
                    db.add(tl)
                    db.flush()
                    from app.services.realtime import publish_incident_timeline

                    publish_incident_timeline(inc.id, tl)
    return matches


def correlate_security_event(db: Session, event: SecurityEvent) -> List[Dict[str, Any]]:
    """Correlate a newly ingested internal security event against active canonical indicators."""
    from app.services.alerts import evaluate_alert_rules_for_indicator

    candidates: List[tuple[str, str]] = []
    if event.src_ip:
        candidates.append(("ip", event.src_ip))
    if event.dst_ip:
        candidates.append(("ip", event.dst_ip))
    if event.domain:
        candidates.append(("domain", event.domain.lower()))
    if event.url:
        candidates.append(("url", event.url.rstrip("/")))
    if event.file_hash:
        candidates.append(("hash_sha256", event.file_hash.lower()))

    matched_summaries: List[Dict[str, Any]] = []
    for ioc_type, val in candidates:
        stmt = select(Indicator).where(Indicator.value == val)
        if ioc_type != "hash_sha256":
            stmt = stmt.where(Indicator.type == ioc_type)
        indicator = db.execute(stmt).scalar_one_or_none()
        if indicator is None:
            continue
        matches = correlate_indicator_with_events(db, indicator)
        alerts = evaluate_alert_rules_for_indicator(db, indicator, "internal-telemetry")
        matched_summaries.append(
            {
                "indicator_id": indicator.id,
                "value": indicator.value,
                "type": indicator.type,
                "severity_score": indicator.severity_score,
                "sightings_count": len(matches),
                "alerts_raised": len(alerts),
            }
        )
    return matched_summaries
