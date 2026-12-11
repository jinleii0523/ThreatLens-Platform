import os
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission
from app.db.models import Report, User
from app.db.session import get_db
from app.schemas.feed import ReportCreate, ReportOut
from app.services.audit import write_audit_log
from app.services.reporting import generate_report_record

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get("", response_model=List[ReportOut])
def list_reports(
    user: User = Depends(require_permission(Permission.GENERATE_REPORTS)),
    db: Session = Depends(get_db),
) -> List[ReportOut]:
    rows = db.execute(select(Report).order_by(Report.created_at.desc())).scalars().all()
    return [ReportOut.model_validate(r) for r in rows]


@router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report(
    payload: ReportCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.GENERATE_REPORTS)),
    db: Session = Depends(get_db),
) -> ReportOut:
    report = generate_report_record(
        db,
        title=payload.title,
        report_type=payload.report_type,
        fmt=payload.format,
        actor=user,
        incident_id=payload.incident_id,
    )
    write_audit_log(
        db,
        action="report.generated",
        resource_type="report",
        resource_id=report.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"title": report.title, "format": report.format, "type": report.report_type},
    )
    return ReportOut.model_validate(report)


@router.get("/{report_id}/download")
def download_report(
    report_id: str,
    user: User = Depends(require_permission(Permission.GENERATE_REPORTS)),
    db: Session = Depends(get_db),
):
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    if report.format == "pdf" and report.file_path and os.path.exists(report.file_path):
        return FileResponse(
            report.file_path,
            media_type="application/pdf",
            filename=os.path.basename(report.file_path),
        )
    return JSONResponse(content=report.summary or {})
