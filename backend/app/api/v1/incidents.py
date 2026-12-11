from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission
from app.db.models import (
    Incident,
    IncidentAlert,
    IncidentIndicator,
    IncidentTimeline,
    User,
)
from app.db.session import get_db
from app.schemas.incident import (
    IncidentCreate,
    IncidentOut,
    IncidentUpdate,
    TimelineEntryCreate,
    TimelineEntryOut,
)
from app.services.audit import write_audit_log
from app.services.realtime import publish_incident_timeline

router = APIRouter(prefix="/incidents", tags=["Incidents"])


def _serialize_incident(db: Session, inc: Incident) -> IncidentOut:
    ind_ids = (
        db.execute(
            select(IncidentIndicator.indicator_id).where(
                IncidentIndicator.incident_id == inc.id
            )
        )
        .scalars()
        .all()
    )
    alert_ids = (
        db.execute(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == inc.id))
        .scalars()
        .all()
    )
    return IncidentOut(
        id=inc.id,
        title=inc.title,
        description=inc.description,
        severity=inc.severity,
        status=inc.status,
        commander_id=inc.commander_id,
        kill_chain_stage=inc.kill_chain_stage,
        diamond_model=inc.diamond_model,
        containment_checklist=inc.containment_checklist or [],
        indicator_ids=list(ind_ids),
        alert_ids=list(alert_ids),
        created_at=inc.created_at,
        updated_at=inc.updated_at,
    )


@router.get("", response_model=List[IncidentOut])
def list_incidents(
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> List[IncidentOut]:
    rows = db.execute(select(Incident).order_by(Incident.created_at.desc())).scalars().all()
    return [_serialize_incident(db, inc) for inc in rows]


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.MANAGE_INCIDENTS)),
    db: Session = Depends(get_db),
) -> IncidentOut:
    inc = Incident(
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        status="open",
        commander_id=user.id,
        kill_chain_stage=payload.kill_chain_stage,
        diamond_model=payload.diamond_model
        or {
            "adversary": "Under Investigation",
            "capability": "Unknown",
            "infrastructure": "Linked IOCs",
            "victim": "Internal Assets",
        },
        containment_checklist=[
            {"step": "Verify scope and internal sightings", "done": False},
            {"step": "Block confirmed malicious indicators", "done": False},
            {"step": "Contain impacted endpoints", "done": False},
        ],
    )
    db.add(inc)
    db.flush()

    for ind_id in payload.indicator_ids:
        db.add(IncidentIndicator(incident_id=inc.id, indicator_id=ind_id))
    for alert_id in payload.alert_ids:
        db.add(IncidentAlert(incident_id=inc.id, alert_id=alert_id))

    tl = IncidentTimeline(
        incident_id=inc.id,
        event_type="incident_created",
        summary=f"Incident created by {user.full_name}",
        actor_id=user.id,
        source="incident_commander",
    )
    db.add(tl)
    db.commit()
    db.refresh(inc)

    write_audit_log(
        db,
        action="incident.created",
        resource_type="incident",
        resource_id=inc.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"title": inc.title, "severity": inc.severity},
    )
    return _serialize_incident(db, inc)


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(
    incident_id: str,
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> IncidentOut:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _serialize_incident(db, inc)


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    request: Request,
    user: User = Depends(require_permission(Permission.MANAGE_INCIDENTS, allow_limited=False)),
    db: Session = Depends(get_db),
) -> IncidentOut:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    if payload.status is not None:
        inc.status = payload.status
    if payload.severity is not None:
        inc.severity = payload.severity
    if payload.kill_chain_stage is not None:
        inc.kill_chain_stage = payload.kill_chain_stage
    if payload.containment_checklist is not None:
        inc.containment_checklist = payload.containment_checklist
    if payload.diamond_model is not None:
        inc.diamond_model = payload.diamond_model

    tl = IncidentTimeline(
        incident_id=inc.id,
        event_type="incident_updated",
        summary=f"Incident updated by {user.full_name} (status={inc.status}, stage={inc.kill_chain_stage})",
        actor_id=user.id,
        source="incident_commander",
    )
    db.add(tl)
    db.commit()
    db.refresh(inc)
    db.refresh(tl)
    publish_incident_timeline(inc.id, tl)

    write_audit_log(
        db,
        action="incident.updated",
        resource_type="incident",
        resource_id=inc.id,
        actor=user,
        ip_address=get_client_ip(request),
        details=payload.model_dump(exclude_none=True),
    )
    return _serialize_incident(db, inc)


@router.get("/{incident_id}/timeline", response_model=List[TimelineEntryOut])
def get_incident_timeline(
    incident_id: str,
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> List[TimelineEntryOut]:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    rows = (
        db.execute(
            select(IncidentTimeline)
            .where(IncidentTimeline.incident_id == incident_id)
            .order_by(IncidentTimeline.occurred_at.asc())
        )
        .scalars()
        .all()
    )
    return [TimelineEntryOut.model_validate(r) for r in rows]


@router.post("/{incident_id}/timeline", response_model=TimelineEntryOut, status_code=201)
def append_incident_timeline(
    incident_id: str,
    payload: TimelineEntryCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.MANAGE_INCIDENTS)),
    db: Session = Depends(get_db),
) -> TimelineEntryOut:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    entry = IncidentTimeline(
        incident_id=inc.id,
        event_type=payload.event_type,
        summary=payload.summary,
        details=payload.details,
        actor_id=user.id,
        source="analyst_note",
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    publish_incident_timeline(inc.id, entry)

    write_audit_log(
        db,
        action="incident.timeline_appended",
        resource_type="incident",
        resource_id=inc.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"event_type": payload.event_type, "summary": payload.summary},
    )
    return TimelineEntryOut.model_validate(entry)
