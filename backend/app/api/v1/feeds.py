from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission
from app.core.security import encrypt_secret
from app.db.models import Feed, SecurityEvent, User
from app.db.session import get_db
from app.schemas.feed import FeedCreate, FeedOut, FeedUpdate, InboundEventCreate
from app.services.audit import write_audit_log
from app.services.correlation import correlate_security_event
from app.services.ingestion.base import validate_egress_url
from app.services.ingestion.pipeline import run_feed_ingestion

router = APIRouter(tags=["Feeds & Telemetry"])


def _serialize_feed(f: Feed) -> FeedOut:
    return FeedOut(
        id=f.id,
        name=f.name,
        slug=f.slug,
        transport=f.transport,
        url=f.url,
        taxii_collection_id=f.taxii_collection_id,
        poll_interval_minutes=f.poll_interval_minutes,
        enabled=f.enabled,
        default_tlp=f.default_tlp,
        source_reliability=f.source_reliability,
        has_api_key=bool(f.encrypted_api_key),
        last_polled_at=f.last_polled_at,
        last_status=f.last_status,
        last_error=f.last_error,
        total_ingested=f.total_ingested,
    )


@router.get("/feeds", response_model=List[FeedOut])
def list_feeds(
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> List[FeedOut]:
    rows = db.execute(select(Feed).order_by(Feed.name.asc())).scalars().all()
    return [_serialize_feed(f) for f in rows]


@router.post("/feeds", response_model=FeedOut, status_code=status.HTTP_201_CREATED)
def create_feed(
    payload: FeedCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.CONFIGURE_FEEDS)),
    db: Session = Depends(get_db),
) -> FeedOut:
    try:
        validate_egress_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    existing = db.execute(select(Feed).where(Feed.slug == payload.slug)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Feed slug already exists")

    feed = Feed(
        name=payload.name,
        slug=payload.slug,
        transport=payload.transport,
        url=payload.url,
        taxii_collection_id=payload.taxii_collection_id,
        poll_interval_minutes=payload.poll_interval_minutes,
        encrypted_api_key=encrypt_secret(payload.api_key) if payload.api_key else None,
        enabled=payload.enabled,
        default_tlp=payload.default_tlp,
        source_reliability=payload.source_reliability,
    )
    db.add(feed)
    db.commit()
    db.refresh(feed)

    write_audit_log(
        db,
        action="feed.created",
        resource_type="feed",
        resource_id=feed.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"slug": feed.slug, "transport": feed.transport},
    )
    return _serialize_feed(feed)


@router.patch("/feeds/{feed_id}", response_model=FeedOut)
def update_feed(
    feed_id: str,
    payload: FeedUpdate,
    request: Request,
    user: User = Depends(require_permission(Permission.CONFIGURE_FEEDS)),
    db: Session = Depends(get_db),
) -> FeedOut:
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed not found")

    if payload.enabled is not None:
        feed.enabled = payload.enabled
    if payload.poll_interval_minutes is not None:
        feed.poll_interval_minutes = payload.poll_interval_minutes
    if payload.default_tlp is not None:
        feed.default_tlp = payload.default_tlp
    if payload.source_reliability is not None:
        feed.source_reliability = payload.source_reliability
    if payload.api_key is not None:
        feed.encrypted_api_key = encrypt_secret(payload.api_key)

    db.commit()
    db.refresh(feed)
    write_audit_log(
        db,
        action="feed.updated",
        resource_type="feed",
        resource_id=feed.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"slug": feed.slug, "enabled": feed.enabled},
    )
    return _serialize_feed(feed)


@router.post("/feeds/{feed_id}/poll")
def poll_feed_now(
    feed_id: str,
    request: Request,
    user: User = Depends(require_permission(Permission.CONFIGURE_FEEDS)),
    db: Session = Depends(get_db),
) -> dict:
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed not found")

    summary = run_feed_ingestion(db, feed)
    write_audit_log(
        db,
        action="feed.polled",
        resource_type="feed",
        resource_id=feed.id,
        actor=user,
        ip_address=get_client_ip(request),
        details=summary,
    )
    return summary


@router.post("/events/ingest", status_code=status.HTTP_201_CREATED)
def ingest_internal_security_event(
    payload: InboundEventCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.MANAGE_ALERTS)),
    db: Session = Depends(get_db),
) -> dict:
    """FR-29: Inbound SIEM/EDR telemetry webhook for automatic IOC correlation."""
    event = SecurityEvent(
        source_system=payload.source_system,
        event_type=payload.event_type,
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        domain=payload.domain.lower() if payload.domain else None,
        url=payload.url,
        file_hash=payload.file_hash.lower() if payload.file_hash else None,
        asset_name=payload.asset_name,
        severity=payload.severity,
        raw_payload=payload.raw_payload,
    )
    db.add(event)
    db.flush()
    matches = correlate_security_event(db, event)
    db.commit()

    write_audit_log(
        db,
        action="telemetry.event_ingested",
        resource_type="security_event",
        resource_id=event.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"asset": event.asset_name, "matched_indicators": len(matches)},
    )
    return {"event_id": event.id, "correlated_matches": matches}
