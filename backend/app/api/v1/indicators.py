import math
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission, serialize_indicator
from app.core.rbac import Permission, RoleName
from app.db.models import (
    IncidentIndicator,
    Indicator,
    IndicatorAttackMapping,
    IndicatorRelationship,
    IndicatorTag,
    SecurityEvent,
    Tag,
    User,
)
from app.db.session import get_db
from app.schemas.common import PageMeta, PaginatedResponse
from app.schemas.indicator import (
    IndicatorCreate,
    IndicatorOut,
    IndicatorUpdate,
    RelationshipCreate,
    RelationshipOut,
)
from app.services.audit import write_audit_log
from app.services.correlation import correlate_indicator_with_events
from app.services.enrichment.providers import enrich_indicator
from app.services.ingestion.dedup import recalculate_indicator_score, upsert_canonical_indicator
from app.services.ingestion.normalizer import canonicalize_value
from app.services.search_index import index_indicator_document

router = APIRouter(prefix="/indicators", tags=["Indicators"])


@router.get("", response_model=PaginatedResponse[IndicatorOut])
def list_indicators(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    type: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    tlp: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    min_score: int = Query(default=0, ge=0, le=100),
    q: Optional[str] = Query(default=None),
    sort_by: str = Query(default="severity_score", pattern="^(severity_score|last_seen|sightings_count)$"),
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> PaginatedResponse[IndicatorOut]:
    stmt = select(Indicator).where(Indicator.severity_score >= min_score)
    if type:
        stmt = stmt.where(Indicator.type == type)
    if status_filter:
        stmt = stmt.where(Indicator.status == status_filter)
    if tlp:
        stmt = stmt.where(Indicator.tlp == tlp)
    if category:
        stmt = stmt.where(Indicator.category == category)
    if q:
        like_q = f"%{q.strip()}%"
        stmt = stmt.where(or_(Indicator.value.ilike(like_q), Indicator.category.ilike(like_q)))

    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    sort_col = getattr(Indicator, sort_by)
    rows = (
        db.execute(
            stmt.order_by(sort_col.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    items = [serialize_indicator(db, ind) for ind in rows]
    total_pages = max(1, math.ceil(total / page_size))
    return PaginatedResponse(
        items=items,
        meta=PageMeta(total=total, page=page, page_size=page_size, total_pages=total_pages),
    )


@router.post("", response_model=IndicatorOut, status_code=status.HTTP_201_CREATED)
def create_indicator(
    payload: IndicatorCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.ENRICH_TAG_INDICATORS, allow_limited=False)),
    db: Session = Depends(get_db),
) -> IndicatorOut:
    try:
        canonical = canonicalize_value(payload.value, payload.type)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    existing = db.execute(
        select(Indicator).where(Indicator.value == canonical, Indicator.type == payload.type)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Indicator {canonical} ({payload.type}) already exists",
        )

    ind, _ = upsert_canonical_indicator(
        db,
        {
            "value": canonical,
            "type": payload.type,
            "confidence": payload.confidence,
            "tlp": payload.tlp,
            "category": payload.category,
            "tags": [t.lower() for t in payload.tags],
            "attack_techniques": [t.upper() for t in payload.attack_techniques],
            "reported_at": datetime.now(timezone.utc),
        },
        feed_slug="manual",
        feed_name=f"Analyst ({user.email})",
    )
    ind.ttl_days = payload.ttl_days
    ind.expires_at = datetime.now(timezone.utc) + timedelta(days=payload.ttl_days)
    ind.notes = payload.notes
    correlate_indicator_with_events(db, ind)
    db.commit()
    db.refresh(ind)
    index_indicator_document(db, ind)

    write_audit_log(
        db,
        action="indicator.created",
        resource_type="indicator",
        resource_id=ind.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"value": ind.value, "type": ind.type, "tlp": ind.tlp},
    )
    return serialize_indicator(db, ind)


@router.get("/{indicator_id}", response_model=IndicatorOut)
def get_indicator(
    indicator_id: str,
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> IndicatorOut:
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return serialize_indicator(db, ind)


@router.patch("/{indicator_id}", response_model=IndicatorOut)
def update_indicator(
    indicator_id: str,
    payload: IndicatorUpdate,
    request: Request,
    user: User = Depends(require_permission(Permission.ENRICH_TAG_INDICATORS)),
    db: Session = Depends(get_db),
) -> IndicatorOut:
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found")

    # Object-level check (PRD Section 11.1 & 13.2):
    # Threat Hunter has limited edit (tags/notes only); Incident Responder edits incident-linked or lifecycle safely.
    if user.role == RoleName.THREAT_HUNTER.value and (
        payload.status is not None or payload.tlp is not None or payload.ttl_days is not None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Threat Hunter role can only update tags, ATT&CK mappings, and notes",
        )
    if user.role == RoleName.INCIDENT_RESPONDER.value and payload.status == "whitelisted":
        linked = db.execute(
            select(IncidentIndicator.id).where(IncidentIndicator.indicator_id == ind.id)
        ).first()
        if linked is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Incident Responder can only change status of indicators tied to an incident",
            )

    if payload.tlp is not None:
        ind.tlp = payload.tlp
    if payload.status is not None:
        ind.status = payload.status
    if payload.ttl_days is not None:
        ind.ttl_days = payload.ttl_days
        ind.expires_at = datetime.now(timezone.utc) + timedelta(days=payload.ttl_days)
    if payload.notes is not None:
        ind.notes = payload.notes

    if payload.tags is not None:
        db.query(IndicatorTag).filter(IndicatorTag.indicator_id == ind.id).delete()
        for tname in {t.strip().lower() for t in payload.tags if t.strip()}:
            tag = db.execute(select(Tag).where(Tag.name == tname)).scalar_one_or_none()
            if tag is None:
                tag = Tag(name=tname)
                db.add(tag)
                db.flush()
            db.add(IndicatorTag(indicator_id=ind.id, tag_id=tag.id))

    if payload.attack_techniques is not None:
        db.query(IndicatorAttackMapping).filter(
            IndicatorAttackMapping.indicator_id == ind.id
        ).delete()
        for tid in {t.strip().upper() for t in payload.attack_techniques if t.strip()}:
            db.add(IndicatorAttackMapping(indicator_id=ind.id, technique_id=tid))

    db.flush()
    recalculate_indicator_score(db, ind)
    db.commit()
    db.refresh(ind)
    index_indicator_document(db, ind)

    write_audit_log(
        db,
        action="indicator.updated",
        resource_type="indicator",
        resource_id=ind.id,
        actor=user,
        ip_address=get_client_ip(request),
        details=payload.model_dump(exclude_none=True),
    )
    return serialize_indicator(db, ind)


@router.post("/{indicator_id}/enrich")
def trigger_enrichment(
    indicator_id: str,
    force_refresh: bool = Query(default=False),
    request: Request = None,
    user: User = Depends(require_permission(Permission.ENRICH_TAG_INDICATORS)),
    db: Session = Depends(get_db),
) -> dict:
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found")

    result = enrich_indicator(db, ind, force_refresh=force_refresh)
    index_indicator_document(db, ind)
    write_audit_log(
        db,
        action="indicator.enriched",
        resource_type="indicator",
        resource_id=ind.id,
        actor=user,
        ip_address=get_client_ip(request) if request else None,
        details={"cached": result["cached"], "new_score": result["severity_score"]},
    )
    return {
        **result,
        "indicator": serialize_indicator(db, ind).model_dump(),
    }


@router.post("/{indicator_id}/relationships", response_model=RelationshipOut, status_code=201)
def add_relationship(
    indicator_id: str,
    payload: RelationshipCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.ENRICH_TAG_INDICATORS)),
    db: Session = Depends(get_db),
) -> RelationshipOut:
    src = db.get(Indicator, indicator_id)
    dst = db.get(Indicator, payload.target_indicator_id)
    if src is None or dst is None:
        raise HTTPException(status_code=404, detail="Source or target indicator not found")

    existing = db.execute(
        select(IndicatorRelationship).where(
            IndicatorRelationship.source_indicator_id == src.id,
            IndicatorRelationship.target_indicator_id == dst.id,
            IndicatorRelationship.relationship_type == payload.relationship_type,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Relationship already exists")

    rel = IndicatorRelationship(
        source_indicator_id=src.id,
        target_indicator_id=dst.id,
        relationship_type=payload.relationship_type,
        confidence=payload.confidence,
    )
    db.add(rel)
    db.commit()
    db.refresh(rel)

    write_audit_log(
        db,
        action="indicator.relationship_added",
        resource_type="indicator",
        resource_id=src.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"target_id": dst.id, "relationship_type": payload.relationship_type},
    )
    return RelationshipOut(
        id=rel.id,
        source_indicator_id=rel.source_indicator_id,
        target_indicator_id=rel.target_indicator_id,
        target_value=dst.value,
        target_type=dst.type,
        relationship_type=rel.relationship_type,
        confidence=rel.confidence,
    )


@router.get("/{indicator_id}/sightings")
def get_indicator_sightings(
    indicator_id: str,
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> dict:
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found")

    events = correlate_indicator_with_events(db, ind)
    db.commit()
    return {
        "indicator_id": ind.id,
        "value": ind.value,
        "sightings_count": len(events),
        "events": [
            {
                "id": e.id,
                "source_system": e.source_system,
                "event_type": e.event_type,
                "src_ip": e.src_ip,
                "dst_ip": e.dst_ip,
                "domain": e.domain,
                "asset_name": e.asset_name,
                "severity": e.severity,
                "observed_at": e.observed_at.isoformat() if e.observed_at else None,
            }
            for e in events
        ],
    }
