import math
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission
from app.db.models import Alert, AlertRule, Indicator, User
from app.db.session import get_db
from app.schemas.alert import (
    AlertOut,
    AlertRuleCreate,
    AlertRuleOut,
    AlertUpdate,
    EscalateAlertRequest,
)
from app.schemas.common import PageMeta, PaginatedResponse
from app.schemas.incident import IncidentOut
from app.services.alerts import escalate_alert_to_incident, transition_alert
from app.services.audit import write_audit_log

router = APIRouter(prefix="/alerts", tags=["Alerts"])


def _serialize_alert(db: Session, a: Alert) -> AlertOut:
    ind = db.get(Indicator, a.indicator_id) if a.indicator_id else None
    assignee = db.get(User, a.assignee_id) if a.assignee_id else None
    return AlertOut(
        id=a.id,
        title=a.title,
        description=a.description,
        indicator_id=a.indicator_id,
        indicator_value=ind.value if ind else None,
        indicator_type=ind.type if ind else None,
        rule_id=a.rule_id,
        severity_score=a.severity_score,
        severity_label=a.severity_label,
        status=a.status,
        assignee_id=a.assignee_id,
        assignee_name=assignee.full_name if assignee else None,
        correlation_count=a.correlation_count,
        extra_metadata=a.extra_metadata,
        created_at=a.created_at,
        updated_at=a.updated_at,
    )


@router.get("", response_model=PaginatedResponse[AlertOut])
def list_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity_label: Optional[str] = Query(default=None),
    assignee_id: Optional[str] = Query(default=None),
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AlertOut]:
    stmt = select(Alert)
    if status_filter:
        stmt = stmt.where(Alert.status == status_filter)
    if severity_label:
        stmt = stmt.where(Alert.severity_label == severity_label)
    if assignee_id:
        stmt = stmt.where(Alert.assignee_id == assignee_id)

    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(Alert.severity_score.desc(), Alert.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return PaginatedResponse(
        items=[_serialize_alert(db, a) for a in rows],
        meta=PageMeta(
            total=total,
            page=page,
            page_size=page_size,
            total_pages=max(1, math.ceil(total / page_size)),
        ),
    )


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: str,
    payload: AlertUpdate,
    request: Request,
    user: User = Depends(require_permission(Permission.MANAGE_ALERTS)),
    db: Session = Depends(get_db),
) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    try:
        updated = transition_alert(
            db,
            alert,
            status=payload.status,
            assignee_id=payload.assignee_id,
            actor=user,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    db.commit()
    db.refresh(updated)
    write_audit_log(
        db,
        action="alert.updated",
        resource_type="alert",
        resource_id=alert.id,
        actor=user,
        ip_address=get_client_ip(request),
        details=payload.model_dump(exclude_none=True),
    )
    return _serialize_alert(db, updated)


@router.post("/{alert_id}/escalate", response_model=IncidentOut, status_code=201)
def escalate_alert(
    alert_id: str,
    payload: EscalateAlertRequest,
    request: Request,
    user: User = Depends(require_permission(Permission.MANAGE_INCIDENTS)),
    db: Session = Depends(get_db),
) -> IncidentOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    try:
        incident = escalate_alert_to_incident(
            db,
            alert,
            actor=user,
            incident_id=payload.incident_id,
            incident_title=payload.incident_title,
            kill_chain_stage=payload.kill_chain_stage,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    db.commit()
    db.refresh(incident)
    write_audit_log(
        db,
        action="alert.escalated",
        resource_type="incident",
        resource_id=incident.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"alert_id": alert.id, "incident_title": incident.title},
    )
    return IncidentOut(
        id=incident.id,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        status=incident.status,
        commander_id=incident.commander_id,
        kill_chain_stage=incident.kill_chain_stage,
        diamond_model=incident.diamond_model,
        containment_checklist=incident.containment_checklist,
        indicator_ids=[alert.indicator_id] if alert.indicator_id else [],
        alert_ids=[alert.id],
        created_at=incident.created_at,
        updated_at=incident.updated_at,
    )


@router.get("/rules", response_model=List[AlertRuleOut])
def list_alert_rules(
    user: User = Depends(require_permission(Permission.VIEW_DASHBOARDS)),
    db: Session = Depends(get_db),
) -> List[AlertRuleOut]:
    rules = db.execute(select(AlertRule).order_by(AlertRule.created_at.desc())).scalars().all()
    return [AlertRuleOut.model_validate(r) for r in rules]


@router.post("/rules", response_model=AlertRuleOut, status_code=status.HTTP_201_CREATED)
def create_alert_rule(
    payload: AlertRuleCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.MANAGE_ALERTS, allow_limited=False)),
    db: Session = Depends(get_db),
) -> AlertRuleOut:
    existing = db.execute(
        select(AlertRule).where(AlertRule.name == payload.name)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Alert rule name already exists")

    rule = AlertRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)

    write_audit_log(
        db,
        action="alert_rule.created",
        resource_type="alert_rule",
        resource_id=rule.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"name": rule.name, "min_severity": rule.min_severity},
    )
    return AlertRuleOut.model_validate(rule)
