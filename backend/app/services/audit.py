from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.core.logging import correlation_id_ctx
from app.db.models import AuditLog, User


def write_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    actor: Optional[User] = None,
    actor_email: str = "system",
    actor_role: str = "system",
    status: str = "success",
    ip_address: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
    commit: bool = True,
) -> AuditLog:
    """Append an immutable audit log entry for authentication or state-changing actions."""
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else actor_email,
        actor_role=actor.role if actor else actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        status=status,
        correlation_id=correlation_id or correlation_id_ctx.get("-"),
        ip_address=ip_address,
        details=details or {},
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry
