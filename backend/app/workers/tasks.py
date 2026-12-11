from datetime import datetime, timezone

from sqlalchemy import select

from app.db.models import Indicator
from app.db.session import SessionLocal
from app.services.ingestion.dedup import recalculate_indicator_score
from app.services.ingestion.pipeline import poll_all_enabled_feeds
from app.services.realtime import publish_system_health
from app.workers.celery_app import celery_app


@celery_app.task(name="app.workers.tasks.poll_feeds_task")
def poll_feeds_task() -> dict:
    """Scheduled worker task that polls all enabled feeds independently."""
    db = SessionLocal()
    try:
        results = poll_all_enabled_feeds(db)
        publish_system_health("worker.ingestion", "healthy", f"Polled {len(results)} feeds")
        return {"polled": len(results), "results": results}
    finally:
        db.close()


@celery_app.task(name="app.workers.tasks.expire_stale_indicators_task")
def expire_stale_indicators_task() -> dict:
    """FR-08: Automatically age out indicators whose TTL has elapsed."""
    db = SessionLocal()
    now = datetime.now(timezone.utc)
    expired_count = 0
    try:
        candidates = db.execute(
            select(Indicator).where(
                Indicator.status == "active",
                Indicator.expires_at.is_not(None),
                Indicator.expires_at <= now,
            )
        ).scalars().all()
        for ind in candidates:
            ind.status = "expired"
            recalculate_indicator_score(db, ind)
            expired_count += 1
        db.commit()
        return {"expired_count": expired_count}
    finally:
        db.close()
