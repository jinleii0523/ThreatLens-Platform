from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission
from app.core.security import hash_password
from app.db.models import User
from app.db.session import get_db
from app.schemas.auth import UserCreate, UserOut, UserUpdate
from app.services.audit import write_audit_log

router = APIRouter(prefix="/users", tags=["Users & RBAC"])


@router.get("", response_model=List[UserOut])
def list_users(
    user: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
) -> List[UserOut]:
    rows = db.execute(select(User).order_by(User.created_at.asc())).scalars().all()
    return [UserOut.model_validate(u) for u in rows]


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
) -> UserOut:
    existing = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Email already registered")

    new_user = User(
        email=payload.email.lower(),
        full_name=payload.full_name,
        role=payload.role,
        hashed_password=hash_password(payload.password),
        status="active",
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    write_audit_log(
        db,
        action="user.created",
        resource_type="user",
        resource_id=new_user.id,
        actor=actor,
        ip_address=get_client_ip(request),
        details={"email": new_user.email, "role": new_user.role},
    )
    return UserOut.model_validate(new_user)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: str,
    payload: UserUpdate,
    request: Request,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
) -> UserOut:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")

    if payload.full_name is not None:
        target.full_name = payload.full_name
    if payload.role is not None:
        target.role = payload.role
    if payload.status is not None:
        target.status = payload.status
        if payload.status == "active":
            target.failed_login_attempts = 0
            target.locked_until = None

    db.commit()
    db.refresh(target)

    write_audit_log(
        db,
        action="user.updated",
        resource_type="user",
        resource_id=target.id,
        actor=actor,
        ip_address=get_client_ip(request),
        details=payload.model_dump(exclude_none=True),
    )
    return UserOut.model_validate(target)
