from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.rbac import Permission
from app.db.models import User
from app.db.session import get_db
from app.schemas.feed import SearchResponse
from app.services.search_index import faceted_search

router = APIRouter(prefix="/search", tags=["Search"])


@router.get("", response_model=SearchResponse)
def search_intelligence(
    q: Optional[str] = Query(default=None),
    type: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    tlp: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    tag: Optional[str] = Query(default=None),
    technique: Optional[str] = Query(default=None),
    min_score: int = Query(default=0, ge=0, le=100),
    max_score: int = Query(default=100, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
    db: Session = Depends(get_db),
) -> SearchResponse:
    res = faceted_search(
        db,
        q=q,
        ioc_type=type,
        status=status,
        tlp=tlp,
        category=category,
        source=source,
        tag=tag,
        technique=technique,
        min_score=min_score,
        max_score=max_score,
        limit=limit,
        offset=offset,
    )
    return SearchResponse(**res)
