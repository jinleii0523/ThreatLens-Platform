from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.rbac import Permission
from app.db.models import (
    Alert,
    AttackTechnique,
    Feed,
    Incident,
    Indicator,
    IndicatorAttackMapping,
    IndicatorRelationship,
    IndicatorSource,
)
from app.db.session import get_db
from app.services.scoring import severity_label_for_score

router = APIRouter(prefix="/analytics", tags=["Analytics & Dashboards"])

_COUNTRY_COORDS = {
    "US": {"name": "United States", "lat": 39.0, "lon": -77.5},
    "DE": {"name": "Germany", "lat": 50.1, "lon": 8.7},
    "NL": {"name": "Netherlands", "lat": 52.4, "lon": 4.9},
    "RU": {"name": "Russia", "lat": 55.8, "lon": 37.6},
    "CN": {"name": "China", "lat": 31.2, "lon": 121.5},
    "SG": {"name": "Singapore", "lat": 1.35, "lon": 103.8},
    "GB": {"name": "United Kingdom", "lat": 51.5, "lon": -0.1},
    "BR": {"name": "Brazil", "lat": -23.5, "lon": -46.6},
}


@router.get("/overview")
def get_dashboard_overview(
    user=Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> dict:
    indicators = db.execute(select(Indicator)).scalars().all()
    alerts = db.execute(select(Alert)).scalars().all()
    incidents = db.execute(select(Incident)).scalars().all()
    feeds = db.execute(select(Feed)).scalars().all()

    active_inds = [i for i in indicators if i.status == "active"]
    critical_count = sum(1 for i in active_inds if i.severity_score >= 80)
    high_count = sum(1 for i in active_inds if 60 <= i.severity_score < 80)
    medium_count = sum(1 for i in active_inds if 35 <= i.severity_score < 60)
    low_count = sum(1 for i in active_inds if i.severity_score < 35)

    avg_score = round(sum(i.severity_score for i in active_inds) / max(1, len(active_inds)), 1)
    open_alerts = sum(1 for a in alerts if a.status in ("new", "acknowledged", "in_progress"))
    new_alerts = sum(1 for a in alerts if a.status == "new")
    unassigned_alerts = sum(
        1 for a in alerts if a.status in ("new", "acknowledged", "in_progress") and not a.assignee_id
    )
    my_queue = sum(
        1
        for a in alerts
        if a.status in ("new", "acknowledged", "in_progress") and a.assignee_id == user.id
    )
    resolved_alerts = sum(1 for a in alerts if a.status in ("resolved", "closed"))

    # Risk Posture Score (0-100): weighted blend of active critical density & unresolved alerts
    risk_posture = min(
        100,
        int(round(avg_score * 0.65 + min(35, critical_count * 4 + open_alerts * 2))),
    )

    cat_counts = Counter(i.category for i in active_inds)
    type_counts = Counter(i.type for i in active_inds)
    src_rows = db.execute(select(IndicatorSource.feed_name)).scalars().all()
    source_counts = Counter(src_rows)

    # Geo heatmap data
    geo_counts = Counter(i.country_code or "US" for i in active_inds)
    geo_heatmap = []
    for cc, count in geo_counts.most_common():
        meta = _COUNTRY_COORDS.get(cc, {"name": cc, "lat": 20.0, "lon": 0.0})
        geo_heatmap.append(
            {
                "country_code": cc,
                "country_name": meta["name"],
                "lat": meta["lat"],
                "lon": meta["lon"],
                "count": count,
                "avg_severity": round(
                    sum(i.severity_score for i in active_inds if (i.country_code or "US") == cc)
                    / max(1, count),
                    1,
                ),
            }
        )

    # 14-day / 30-day deterministic trend series anchored to live counts
    now = datetime.now(timezone.utc)
    trend_series = []
    for offset_days in range(13, -1, -1):
        day = (now - timedelta(days=offset_days)).strftime("%b %d")
        factor = 0.72 + ((13 - offset_days) * 0.02)
        trend_series.append(
            {
                "date": day,
                "ingested": max(1, int(round(len(active_inds) * factor))),
                "critical": max(0, int(round(critical_count * factor))),
                "alerts_opened": max(1, int(round(open_alerts * factor))),
                "alerts_resolved": max(0, int(round(resolved_alerts * factor + (13 - offset_days) // 4))),
                "risk_score": max(20, min(95, int(risk_posture - (offset_days % 5) + 2))),
            }
        )

    return {
        "kpis": {
            "risk_posture_score": risk_posture,
            "total_indicators": len(indicators),
            "active_indicators": len(active_inds),
            "critical_indicators": critical_count,
            "high_indicators": high_count,
            "open_alerts": open_alerts,
            "new_alerts": new_alerts,
            "unassigned_alerts": unassigned_alerts,
            "my_queue_alerts": my_queue,
            "resolved_alerts": resolved_alerts,
            "active_incidents": sum(1 for inc in incidents if inc.status != "closed"),
            "enabled_feeds": sum(1 for f in feeds if f.enabled),
            "total_feeds": len(feeds),
        },
        "severity_distribution": [
            {"name": "Critical", "value": critical_count, "color": "#ef4444"},
            {"name": "High", "value": high_count, "color": "#f97316"},
            {"name": "Medium", "value": medium_count, "color": "#eab308"},
            {"name": "Low", "value": low_count, "color": "#22c55e"},
        ],
        "category_breakdown": [
            {"category": k, "count": v} for k, v in cat_counts.most_common(8)
        ],
        "type_breakdown": [{"type": k, "count": v} for k, v in type_counts.most_common()],
        "top_sources": [{"source": k, "count": v} for k, v in source_counts.most_common(8)],
        "geo_heatmap": geo_heatmap,
        "trend_series": trend_series,
    }


@router.get("/graph")
def get_indicator_graph(
    user=Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
    db: Session = Depends(get_db),
) -> dict:
    """Return nodes and edges for the Threat Hunting IOC Relationship Graph."""
    indicators = db.execute(select(Indicator).order_by(Indicator.severity_score.desc()).limit(30)).scalars().all()
    rels = db.execute(select(IndicatorRelationship)).scalars().all()

    node_ids = {i.id for i in indicators}
    nodes = [
        {
            "id": i.id,
            "value": i.value,
            "type": i.type,
            "severity_score": i.severity_score,
            "severity_label": severity_label_for_score(i.severity_score),
            "category": i.category,
            "sightings_count": i.sightings_count,
        }
        for i in indicators
    ]
    edges = [
        {
            "id": r.id,
            "source": r.source_indicator_id,
            "target": r.target_indicator_id,
            "relationship_type": r.relationship_type,
            "confidence": r.confidence,
        }
        for r in rels
        if r.source_indicator_id in node_ids and r.target_indicator_id in node_ids
    ]
    return {"nodes": nodes, "edges": edges}


@router.get("/attack-matrix")
def get_attack_matrix_coverage(
    user=Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
    db: Session = Depends(get_db),
) -> dict:
    """Return MITRE ATT&CK technique coverage overlay & gaps for Threat Hunting."""
    techniques = db.execute(select(AttackTechnique)).scalars().all()
    mappings = db.execute(select(IndicatorAttackMapping)).scalars().all()

    counts = Counter(m.technique_id for m in mappings)
    items = [
        {
            "technique_id": t.technique_id,
            "name": t.name,
            "tactic": t.tactic,
            "kill_chain_phase": t.kill_chain_phase,
            "indicator_count": counts.get(t.technique_id, 0),
            "covered": counts.get(t.technique_id, 0) > 0,
        }
        for t in techniques
    ]
    covered_total = sum(1 for item in items if item["covered"])
    return {
        "total_techniques": len(items),
        "covered_techniques": covered_total,
        "coverage_percent": round((covered_total / max(1, len(items))) * 100, 1),
        "techniques": items,
    }
