from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user
from app.core.config import get_settings
from app.core.security import (
    JWTError,
    build_totp_uri,
    create_access_token,
    create_refresh_token,
    decode_token,
    decrypt_secret,
    encrypt_secret,
    generate_totp_secret,
    verify_password,
    verify_totp_code,
)
from app.db.models import RefreshToken, User
from app.db.session import get_db
from app.schemas.auth import (
    LayoutUpdateRequest,
    LoginRequest,
    MfaSetupResponse,
    MfaVerifyRequest,
    RefreshRequest,
    TokenResponse,
    UserOut,
)
from app.schemas.common import MessageResponse
from app.services.audit import write_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    settings = get_settings()
    ip = get_client_ip(request)
    now = datetime.now(timezone.utc)
    user = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()

    if user is None:
        write_audit_log(
            db,
            action="auth.login_failed",
            resource_type="user",
            actor_email=payload.email.lower(),
            status="failure",
            ip_address=ip,
            details={"reason": "unknown_email"},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.locked_until:
        locked_until = (
            user.locked_until.replace(tzinfo=timezone.utc)
            if user.locked_until.tzinfo is None
            else user.locked_until
        )
        if locked_until > now:
            write_audit_log(
                db,
                action="auth.login_locked",
                resource_type="user",
                resource_id=user.id,
                actor=user,
                status="failure",
                ip_address=ip,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Account temporarily locked due to repeated failed attempts",
            )

    if user.status != "active" or not verify_password(payload.password, user.hashed_password):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
        db.commit()
        write_audit_log(
            db,
            action="auth.login_failed",
            resource_type="user",
            resource_id=user.id,
            actor=user,
            status="failure",
            ip_address=ip,
            details={"failed_attempts": user.failed_login_attempts},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.mfa_enabled:
        secret = decrypt_secret(user.encrypted_totp_secret or "")
        if not payload.totp_code or not verify_totp_code(secret, payload.totp_code):
            write_audit_log(
                db,
                action="auth.mfa_failed",
                resource_type="user",
                resource_id=user.id,
                actor=user,
                status="failure",
                ip_address=ip,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Valid TOTP MFA code required",
            )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    access = create_access_token(user.id, user.role, user.email)
    refresh, jti, expires_at = create_refresh_token(user.id)
    db.add(RefreshToken(jti=jti, user_id=user.id, expires_at=expires_at))
    db.commit()

    write_audit_log(
        db,
        action="auth.login_success",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=ip,
    )

    return TokenResponse(
        access_token=access,
        refresh_token=refresh,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        user=UserOut.model_validate(user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_tokens(
    payload: RefreshRequest, request: Request, db: Session = Depends(get_db)
) -> TokenResponse:
    settings = get_settings()
    ip = get_client_ip(request)
    try:
        decoded = decode_token(payload.refresh_token)
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token"
        ) from exc

    if decoded.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    token_row = db.execute(
        select(RefreshToken).where(RefreshToken.jti == decoded.get("jti"))
    ).scalar_one_or_none()
    if token_row is None or token_row.revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token revoked or unknown"
        )

    user = db.get(User, token_row.user_id)
    if user is None or user.status != "active":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive")

    # Rotate refresh token
    token_row.revoked = True
    access = create_access_token(user.id, user.role, user.email)
    new_refresh, new_jti, new_exp = create_refresh_token(user.id)
    db.add(RefreshToken(jti=new_jti, user_id=user.id, expires_at=new_exp))
    db.commit()

    write_audit_log(
        db,
        action="auth.token_refreshed",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=ip,
    )
    return TokenResponse(
        access_token=access,
        refresh_token=new_refresh,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        user=UserOut.model_validate(user),
    )


@router.post("/logout", response_model=MessageResponse)
def logout(
    payload: RefreshRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    try:
        decoded = decode_token(payload.refresh_token)
        token_row = db.execute(
            select(RefreshToken).where(
                RefreshToken.jti == decoded.get("jti"), RefreshToken.user_id == user.id
            )
        ).scalar_one_or_none()
        if token_row:
            token_row.revoked = True
            db.commit()
    except JWTError:
        pass
    write_audit_log(
        db,
        action="auth.logout",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=get_client_ip(request),
    )
    return MessageResponse(message="Logged out")


@router.get("/me", response_model=UserOut)
def get_me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(user)


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def setup_mfa(
    request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> MfaSetupResponse:
    secret = generate_totp_secret()
    user.encrypted_totp_secret = encrypt_secret(secret)
    db.commit()
    write_audit_log(
        db,
        action="auth.mfa_setup_initiated",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=get_client_ip(request),
    )
    return MfaSetupResponse(secret=secret, provisioning_uri=build_totp_uri(secret, user.email))


@router.post("/mfa/verify", response_model=MessageResponse)
def enable_mfa(
    payload: MfaVerifyRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    if not user.encrypted_totp_secret:
        raise HTTPException(status_code=400, detail="MFA setup not initiated")
    secret = decrypt_secret(user.encrypted_totp_secret)
    if not verify_totp_code(secret, payload.totp_code):
        raise HTTPException(status_code=400, detail="Invalid TOTP verification code")
    user.mfa_enabled = True
    db.commit()
    write_audit_log(
        db,
        action="auth.mfa_enabled",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=get_client_ip(request),
    )
    return MessageResponse(message="MFA enabled")


@router.put("/layout", response_model=UserOut)
def save_dashboard_layout(
    payload: LayoutUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserOut:
    user.dashboard_layout = payload.dashboard_layout
    db.commit()
    db.refresh(user)
    write_audit_log(
        db,
        action="user.layout_saved",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=get_client_ip(request),
    )
    return UserOut.model_validate(user)
