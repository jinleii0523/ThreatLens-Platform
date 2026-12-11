import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import require_permission
from app.core.rbac import Permission
from app.db.models import User
from app.services.enrichment.providers import (
    enrich_domain_analysis,
    enrich_hash_lookup,
    enrich_ip_reputation,
)

router = APIRouter(tags=["Analysis & Enrichment"])


@router.get("/reputation/ip/{ip}")
def analyze_ip(
    ip: str,
    refresh: bool = Query(default=False),
    user: User = Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
) -> dict:
    try:
        canonical = str(ipaddress.ip_address(ip.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid IP address") from exc
    data, cached = enrich_ip_reputation(canonical, force_refresh=refresh)
    return {"cached": cached, "analysis": data}


@router.get("/hash/{sha256}")
def analyze_hash(
    sha256: str,
    refresh: bool = Query(default=False),
    user: User = Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
) -> dict:
    cleaned = sha256.strip().lower()
    if len(cleaned) not in (32, 40, 64) or not all(c in "0123456789abcdef" for c in cleaned):
        raise HTTPException(status_code=422, detail="Invalid MD5/SHA1/SHA256 hash")
    data, cached = enrich_hash_lookup(cleaned, force_refresh=refresh)
    return {"cached": cached, "analysis": data}


@router.get("/domains/{domain}/analysis")
def analyze_domain(
    domain: str,
    refresh: bool = Query(default=False),
    user: User = Depends(require_permission(Permission.SEARCH_INTELLIGENCE)),
) -> dict:
    cleaned = domain.strip().lower()
    if "." not in cleaned or len(cleaned) > 253:
        raise HTTPException(status_code=422, detail="Invalid domain name")
    data, cached = enrich_domain_analysis(cleaned, force_refresh=refresh)
    return {"cached": cached, "analysis": data}
