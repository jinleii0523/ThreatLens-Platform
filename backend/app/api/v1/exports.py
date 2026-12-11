from typing import Optional

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission, RoleName
from app.db.models import Indicator, User
from app.db.session import get_db
from app.services.audit import write_audit_log
from app.services.reporting import build_csv_export, build_stix_bundle

router = APIRouter(prefix="/export", tags=["Exports"])


def _effective_tlp_ceiling(user: User, requested_max_tlp: str) -> str:
    """Only Admin & Incident Responder can explicitly export TLP:RED; others capped at amber."""
    if requested_max_tlp == "red" and user.role not in (
        RoleName.ADMIN.value,
        RoleName.INCIDENT_RESPONDER.value,
    ):
        return "amber"
    return requested_max_tlp


@router.get("/stix")
def export_stix_bundle(
    min_score: int = Query(default=0, ge=0, le=100),
    status_filter: str = Query(default="active", alias="status"),
    max_tlp: str = Query(default="amber", pattern="^(clear|green|amber|red)$"),
    category: Optional[str] = Query(default=None),
    request: Request = None,
    user: User = Depends(require_permission(Permission.CREATE_HUNTS_EXPORT)),
    db: Session = Depends(get_db),
):
    stmt = select(Indicator).where(
        Indicator.severity_score >= min_score,
        Indicator.status == status_filter,
    )
    if category:
        stmt = stmt.where(Indicator.category == category)
    indicators = list(db.execute(stmt.order_by(Indicator.severity_score.desc())).scalars().all())
    ceiling = _effective_tlp_ceiling(user, max_tlp)
    bundle = build_stix_bundle(db, indicators, max_tlp=ceiling)

    write_audit_log(
        db,
        action="export.stix",
        resource_type="indicator_bundle",
        actor=user,
        ip_address=get_client_ip(request) if request else None,
        details={
            "exported_count": len(bundle["objects"]),
            "tlp_excluded": bundle["x_tlp_excluded_count"],
            "tlp_ceiling": ceiling,
        },
    )
    return JSONResponse(content=bundle)


@router.get("/csv")
def export_csv(
    min_score: int = Query(default=0, ge=0, le=100),
    status_filter: str = Query(default="active", alias="status"),
    max_tlp: str = Query(default="amber", pattern="^(clear|green|amber|red)$"),
    request: Request = None,
    user: User = Depends(require_permission(Permission.CREATE_HUNTS_EXPORT)),
    db: Session = Depends(get_db),
):
    indicators = list(
        db.execute(
            select(Indicator)
            .where(Indicator.severity_score >= min_score, Indicator.status == status_filter)
            .order_by(Indicator.severity_score.desc())
        )
        .scalars()
        .all()
    )
    ceiling = _effective_tlp_ceiling(user, max_tlp)
    csv_body, excluded = build_csv_export(db, indicators, max_tlp=ceiling)

    write_audit_log(
        db,
        action="export.csv",
        resource_type="indicator_csv",
        actor=user,
        ip_address=get_client_ip(request) if request else None,
        details={"tlp_excluded": excluded, "tlp_ceiling": ceiling},
    )
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="threatlens_indicators.csv"',
            "X-TLP-Excluded-Count": str(excluded),
        },
    )
