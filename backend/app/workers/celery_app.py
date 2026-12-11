from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "threatlens",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    beat_schedule={
        "poll-enabled-feeds-every-15m": {
            "task": "app.workers.tasks.poll_feeds_task",
            "schedule": crontab(minute="*/15"),
        },
        "expire-stale-indicators-hourly": {
            "task": "app.workers.tasks.expire_stale_indicators_task",
            "schedule": crontab(minute=5),
        },
    },
)
