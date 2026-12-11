import csv
import io
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Alert,
    AuditLog,
    Incident,
    IncidentIndicator,
    IncidentTimeline,
    Indicator,
    IndicatorAttackMapping,
    IndicatorSource,
    Report,
    User,
)

TLP_MARKING_IDS = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

TLP_LEVELS = {"clear": 0, "green": 1, "amber": 2, "red": 3}


def _to_stix_pattern(ioc_type: str, value: str) -> str:
    escaped = value.replace("'", "\\'")
    mapping = {
        "ip": f"[ipv4-addr:value = '{escaped}']",
        "domain": f"[domain-name:value = '{escaped}']",
        "url": f"[url:value = '{escaped}']",
        "email": f"[email-addr:value = '{escaped}']",
        "hash_md5": f"[file:hashes.'MD5' = '{escaped}']",
        "hash_sha1": f"[file:hashes.'SHA-1' = '{escaped}']",
        "hash_sha256": f"[file:hashes.'SHA-256' = '{escaped}']",
        "cve": f"[vulnerability:name = '{escaped}']",
    }
    return mapping.get(ioc_type, f"[x-threatlens-ioc:value = '{escaped}']")


def filter_indicators_by_tlp(
    indicators: List[Indicator], max_tlp: str = "amber"
) -> Tuple[List[Indicator], int]:
    """Enforce PRD Section 13.3: TLP markings honoured on export (default excludes TLP:RED)."""
    ceiling = TLP_LEVELS.get(max_tlp.lower(), 2)
    allowed = [ind for ind in indicators if TLP_LEVELS.get(ind.tlp.lower(), 2) <= ceiling]
    excluded = len(indicators) - len(allowed)
    return allowed, excluded


def build_stix_bundle(
    db: Session,
    indicators: List[Indicator],
    *,
    max_tlp: str = "amber",
) -> Dict[str, Any]:
    allowed, excluded_count = filter_indicators_by_tlp(indicators, max_tlp=max_tlp)
    objects: List[Dict[str, Any]] = []
    seen_markings: set[str] = set()

    for ind in allowed:
        tlp_key = ind.tlp.lower() if ind.tlp.lower() in TLP_MARKING_IDS else "amber"
        marking_id = TLP_MARKING_IDS[tlp_key]
        if tlp_key not in seen_markings:
            seen_markings.add(tlp_key)
            objects.append(
                {
                    "type": "marking-definition",
                    "spec_version": "2.1",
                    "id": marking_id,
                    "created": "2026-01-01T00:00:00.000Z",
                    "definition_type": "tlp",
                    "name": f"TLP:{tlp_key.upper()}",
                    "definition": {"tlp": tlp_key},
                }
            )

        techniques = (
            db.execute(
                select(IndicatorAttackMapping.technique_id).where(
                    IndicatorAttackMapping.indicator_id == ind.id
                )
            )
            .scalars()
            .all()
        )
        sources = (
            db.execute(
                select(IndicatorSource.feed_name).where(
                    IndicatorSource.indicator_id == ind.id
                )
            )
            .scalars()
            .all()
        )

        stix_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{ind.type}:{ind.value}')}"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": stix_id,
                "created": (ind.first_seen or datetime.now(timezone.utc)).isoformat(),
                "modified": (ind.last_seen or datetime.now(timezone.utc)).isoformat(),
                "name": f"{ind.type.upper()}: {ind.value}",
                "description": (
                    f"ThreatLens severity {ind.severity_score}/100 ({ind.category}); "
                    f"sources={', '.join(sources) or 'internal'}; ATT&CK={', '.join(techniques) or 'none'}"
                ),
                "indicator_types": [ind.category],
                "pattern": _to_stix_pattern(ind.type, ind.value),
                "pattern_type": "stix",
                "valid_from": (ind.first_seen or datetime.now(timezone.utc)).isoformat(),
                "confidence": ind.confidence,
                "labels": [ind.category, f"severity-{ind.severity_score}", *techniques],
                "object_marking_refs": [marking_id],
                "x_threatlens_severity": ind.severity_score,
                "x_threatlens_sightings": ind.sightings_count,
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "x_tlp_ceiling": max_tlp.upper(),
        "x_tlp_excluded_count": excluded_count,
        "objects": objects,
    }


def build_csv_export(
    db: Session,
    indicators: List[Indicator],
    *,
    max_tlp: str = "amber",
) -> Tuple[str, int]:
    allowed, excluded_count = filter_indicators_by_tlp(indicators, max_tlp=max_tlp)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "value",
            "type",
            "severity_score",
            "confidence",
            "tlp",
            "status",
            "category",
            "country_code",
            "asn",
            "sightings_count",
            "sources",
            "attack_techniques",
            "first_seen",
            "last_seen",
        ]
    )
    for ind in allowed:
        sources = (
            db.execute(
                select(IndicatorSource.feed_slug).where(IndicatorSource.indicator_id == ind.id)
            )
            .scalars()
            .all()
        )
        techs = (
            db.execute(
                select(IndicatorAttackMapping.technique_id).where(
                    IndicatorAttackMapping.indicator_id == ind.id
                )
            )
            .scalars()
            .all()
        )
        writer.writerow(
            [
                ind.id,
                ind.value,
                ind.type,
                ind.severity_score,
                ind.confidence,
                ind.tlp.upper(),
                ind.status,
                ind.category,
                ind.country_code or "",
                ind.asn or "",
                ind.sightings_count,
                "|".join(sources),
                "|".join(techs),
                ind.first_seen.isoformat() if ind.first_seen else "",
                ind.last_seen.isoformat() if ind.last_seen else "",
            ]
        )
    return buf.getvalue(), excluded_count


def generate_report_record(
    db: Session,
    *,
    title: str,
    report_type: str,
    fmt: str,
    actor: User,
    incident_id: Optional[str] = None,
    output_dir: str = "./generated_reports",
) -> Report:
    """Generate an executive, incident, or threat brief report (PDF or JSON) and record metadata."""
    os.makedirs(output_dir, exist_ok=True)
    report_id = str(uuid.uuid4())

    total_indicators = len(db.execute(select(Indicator.id)).scalars().all())
    critical_indicators = db.execute(
        select(Indicator)
        .where(Indicator.status == "active", Indicator.severity_score >= 80)
        .order_by(Indicator.severity_score.desc())
        .limit(15)
    ).scalars().all()
    open_alerts = len(
        db.execute(select(Alert.id).where(Alert.status.in_(["new", "acknowledged", "in_progress"])))
        .scalars()
        .all()
    )
    resolved_alerts = len(
        db.execute(select(Alert.id).where(Alert.status.in_(["resolved", "closed"])))
        .scalars()
        .all()
    )

    incident_data: Optional[Dict[str, Any]] = None
    timeline_entries: List[IncidentTimeline] = []
    if incident_id:
        inc = db.get(Incident, incident_id)
        if inc:
            timeline_entries = list(
                db.execute(
                    select(IncidentTimeline)
                    .where(IncidentTimeline.incident_id == inc.id)
                    .order_by(IncidentTimeline.occurred_at.asc())
                )
                .scalars()
                .all()
            )
            linked_ind_ids = (
                db.execute(
                    select(IncidentIndicator.indicator_id).where(
                        IncidentIndicator.incident_id == inc.id
                    )
                )
                .scalars()
                .all()
            )
            incident_data = {
                "id": inc.id,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "kill_chain_stage": inc.kill_chain_stage,
                "linked_indicator_count": len(linked_ind_ids),
                "timeline_count": len(timeline_entries),
            }

    recent_audits = db.execute(
        select(AuditLog).order_by(AuditLog.created_at.desc()).limit(10)
    ).scalars().all()

    summary: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": actor.email,
        "report_type": report_type,
        "total_indicators": total_indicators,
        "critical_active_count": len(critical_indicators),
        "open_alerts": open_alerts,
        "resolved_alerts": resolved_alerts,
        "top_indicators": [
            {
                "value": i.value,
                "type": i.type,
                "severity_score": i.severity_score,
                "category": i.category,
                "tlp": i.tlp.upper(),
            }
            for i in critical_indicators[:10]
        ],
        "incident": incident_data,
        "recent_audit_events": len(recent_audits),
    }

    file_path: Optional[str] = None
    if fmt == "pdf":
        pdf_path = str(Path(output_dir) / f"threatlens_{report_type}_{report_id[:8]}.pdf")
        doc = SimpleDocTemplate(pdf_path, pagesize=letter)
        styles = getSampleStyleSheet()
        elements: List[Any] = [
            Paragraph(f"ThreatLens CTI Report — {title}", styles["Title"]),
            Paragraph(
                f"Type: {report_type.upper()} | Generated by: {actor.full_name} ({actor.email}) | "
                f"UTC: {summary['generated_at']}",
                styles["Normal"],
            ),
            Spacer(1, 12),
            Paragraph("Executive Risk Posture Summary", styles["Heading2"]),
            Paragraph(
                f"Total Active Intelligence Records: {total_indicators} | "
                f"Critical Indicators (Score >= 80): {len(critical_indicators)} | "
                f"Open Alerts: {open_alerts} | Resolved Alerts: {resolved_alerts}",
                styles["Normal"],
            ),
            Spacer(1, 12),
        ]

        if critical_indicators:
            elements.append(Paragraph("Top Critical Indicators", styles["Heading2"]))
            rows = [["Indicator", "Type", "Score", "Category", "TLP", "Sightings"]]
            for ind in critical_indicators[:10]:
                rows.append(
                    [
                        ind.value[:42],
                        ind.type,
                        str(ind.severity_score),
                        ind.category,
                        ind.tlp.upper(),
                        str(ind.sightings_count),
                    ]
                )
            tbl = Table(rows, repeatRows=1)
            tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ]
                )
            )
            elements.append(tbl)
            elements.append(Spacer(1, 12))

        if incident_data and timeline_entries:
            elements.append(Paragraph(f"Incident Timeline — {incident_data['title']}", styles["Heading2"]))
            tl_rows = [["Timestamp (UTC)", "Event Type", "Source", "Summary"]]
            for entry in timeline_entries[:25]:
                tl_rows.append(
                    [
                        entry.occurred_at.strftime("%Y-%m-%d %H:%M") if entry.occurred_at else "-",
                        entry.event_type,
                        entry.source,
                        entry.summary[:70],
                    ]
                )
            tl_tbl = Table(tl_rows, repeatRows=1)
            tl_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ]
                )
            )
            elements.append(tl_tbl)

        doc.build(elements)
        file_path = pdf_path

    report = Report(
        id=report_id,
        title=title,
        report_type=report_type,
        format=fmt,
        status="completed",
        file_path=file_path,
        summary=summary,
        created_by_id=actor.id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
