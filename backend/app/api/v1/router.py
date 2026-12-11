from fastapi import APIRouter

from app.api.v1 import (
    alerts,
    analysis,
    analytics,
    audit,
    auth,
    exports,
    feeds,
    hunts,
    incidents,
    indicators,
    reports,
    search,
    users,
    ws,
)

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(indicators.router)
api_router.include_router(analysis.router)
api_router.include_router(search.router)
api_router.include_router(alerts.router)
api_router.include_router(incidents.router)
api_router.include_router(feeds.router)
api_router.include_router(reports.router)
api_router.include_router(exports.router)
api_router.include_router(hunts.router)
api_router.include_router(users.router)
api_router.include_router(audit.router)
api_router.include_router(analytics.router)
api_router.include_router(ws.router)
