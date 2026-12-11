from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import Permission, has_permission
from app.core.security import JWTError, decode_token
from app.db.models import (
    Enrichment,
    Indicator,
    IndicatorAttackMapping,
    IndicatorRelationship,
    IndicatorSource,
    IndicatorTag,
    Tag,
    User,
)
from app.db.session import get_db
from app.schemas.indicator import EnrichmentOut, IndicatorOut, IndicatorSourceOut, RelationshipOut
from app.services.scoring import severity_label_for_score

bearer_scheme = HTTPBearer(auto_error=False)


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token",
        )
    try:
        payload = decode_token(credentials.credentials)
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
        )

    user = db.get(User, payload.get("sub"))
    if user is None or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account inactive or not found",
        )
    return user


def require_permission(permission: Permission, allow_limited: bool = True):
    """Server-side RBAC enforcement dependency."""

    def _checker(user: User = Depends(get_current_user)) -> User:
        if not has_permission(user.role, permission, allow_limited=allow_limited):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' lacks permission '{permission.value}'",
            )
        return user

    return _checker


def serialize_indicator(db: Session, ind: Indicator) -> IndicatorOut:
    tags = (
        db.execute(
            select(Tag.name)
            .join(IndicatorTag, IndicatorTag.tag_id == Tag.id)
            .where(IndicatorTag.indicator_id == ind.id)
        )
        .scalars()
        .all()
    )
    techniques = (
        db.execute(
            select(IndicatorAttackMapping.technique_id).where(
                IndicatorAttackMapping.indicator_id == ind.id
            )
        )
        .scalars()
        .all()
    )
    sources = (
        db.execute(select(IndicatorSource).where(IndicatorSource.indicator_id == ind.id))
        .scalars()
        .all()
    )
    enrichments = (
        db.execute(select(Enrichment).where(Enrichment.indicator_id == ind.id))
        .scalars()
        .all()
    )
    rels = (
        db.execute(
            select(IndicatorRelationship).where(
                IndicatorRelationship.source_indicator_id == ind.id
            )
        )
        .scalars()
        .all()
    )
    rel_outs: list[RelationshipOut] = []
    for r in rels:
        target = db.get(Indicator, r.target_indicator_id)
        rel_outs.append(
            RelationshipOut(
                id=r.id,
                source_indicator_id=r.source_indicator_id,
                target_indicator_id=r.target_indicator_id,
                target_value=target.value if target else None,
                target_type=target.type if target else None,
                relationship_type=r.relationship_type,
                confidence=r.confidence,
            )
        )

    return IndicatorOut(
        id=ind.id,
        value=ind.value,
        type=ind.type,
        severity_score=ind.severity_score,
        severity_label=severity_label_for_score(ind.severity_score),
        confidence=ind.confidence,
        tlp=ind.tlp,
        status=ind.status,
        category=ind.category,
        country_code=ind.country_code,
        asn=ind.asn,
        ttl_days=ind.ttl_days,
        expires_at=ind.expires_at,
        first_seen=ind.first_seen,
        last_seen=ind.last_seen,
        sightings_count=ind.sightings_count,
        notes=ind.notes,
        score_breakdown=ind.score_breakdown,
        tags=list(tags),
        attack_techniques=list(techniques),
        sources=[IndicatorSourceOut.model_validate(s) for s in sources],
        enrichments=[EnrichmentOut.model_validate(e) for e in enrichments],
        relationships=rel_outs,
    )
