from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_permission
from app.core.rbac import Permission
from app.db.models import SavedHunt, User
from app.db.session import get_db
from app.schemas.feed import HuntCreate, HuntOut
from app.services.audit import write_audit_log
from app.services.search_index import faceted_search

router = APIRouter(prefix="/hunts", tags=["Threat Hunting"])


@router.get("", response_model=List[HuntOut])
def list_hunts(
    user: User = Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
    db: Session = Depends(get_db),
) -> List[HuntOut]:
    rows = (
        db.execute(
            select(SavedHunt)
            .where(or_(SavedHunt.is_shared.is_(True), SavedHunt.owner_id == user.id))
            .order_by(SavedHunt.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [HuntOut.model_validate(h) for h in rows]


@router.post("", response_model=HuntOut, status_code=status.HTTP_201_CREATED)
def create_hunt(
    payload: HuntCreate,
    request: Request,
    user: User = Depends(require_permission(Permission.CREATE_HUNTS_EXPORT, allow_limited=False)),
    db: Session = Depends(get_db),
) -> HuntOut:
    # Preview hit count immediately
    dsl = payload.query_dsl or {}
    search_res = faceted_search(
        db,
        q=dsl.get("q"),
        ioc_type=dsl.get("type"),
        status=dsl.get("status"),
        tlp=dsl.get("tlp"),
        category=dsl.get("category"),
        source=dsl.get("source"),
        tag=dsl.get("tag"),
        technique=dsl.get("technique"),
        min_score=int(dsl.get("min_score", 0)),
        limit=100,
    )
    hunt = SavedHunt(
        name=payload.name,
        description=payload.description,
        query_dsl=dsl,
        owner_id=user.id,
        is_shared=payload.is_shared,
        hit_count=search_res["total"],
        last_run_at=datetime.now(timezone.utc),
    )
    db.add(hunt)
    db.commit()
    db.refresh(hunt)

    write_audit_log(
        db,
        action="hunt.created",
        resource_type="saved_hunt",
        resource_id=hunt.id,
        actor=user,
        ip_address=get_client_ip(request),
        details={"name": hunt.name, "hit_count": hunt.hit_count},
    )
    return HuntOut.model_validate(hunt)


@router.post("/{hunt_id}/run")
def run_saved_hunt(
    hunt_id: str,
    user: User = Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
    db: Session = Depends(get_db),
) -> dict:
    hunt = db.get(SavedHunt, hunt_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail="Saved hunt not found")
    dsl = hunt.query_dsl or {}
    res = faceted_search(
        db,
        q=dsl.get("q"),
        ioc_type=dsl.get("type"),
        status=dsl.get("status"),
        tlp=dsl.get("tlp"),
        category=dsl.get("category"),
        source=dsl.get("source"),
        tag=dsl.get("tag"),
        technique=dsl.get("technique"),
        min_score=int(dsl.get("min_score", 0)),
        limit=100,
    )
    hunt.hit_count = res["total"]
    hunt.last_run_at = datetime.now(timezone.utc)
    db.commit()
    return {"hunt": HuntOut.model_validate(hunt).model_dump(), "results": res}
