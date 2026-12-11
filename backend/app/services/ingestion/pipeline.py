from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Feed
from app.services.ingestion.base import RawFeedRecord
from app.services.ingestion.connectors import fetch_feed_records
from app.services.ingestion.dedup import upsert_canonical_indicator
from app.services.ingestion.normalizer import normalize_record


def run_feed_ingestion(
    db: Session,
    feed: Feed,
    override_records: Optional[List[RawFeedRecord]] = None,
) -> Dict[str, Any]:
    """
    Execute idempotent ingestion for a single feed:
    fetch -> normalize -> deduplicate/upsert -> score -> correlate -> search index -> realtime notify.
    """
    from app.services.alerts import evaluate_alert_rules_for_indicator
    from app.services.correlation import correlate_indicator_with_events
    from app.services.realtime import publish_high_severity_indicator
    from app.services.search_index import index_indicator_document

    now = datetime.now(timezone.utc)
    raw_records = override_records if override_records is not None else fetch_feed_records(feed)

    ingested_count = 0
    created_count = 0
    deduped_count = 0
    skipped_count = 0
    alerts_raised = 0

    for raw in raw_records:
        normalized = normalize_record(raw, default_tlp=feed.default_tlp)
        if normalized is None:
            skipped_count += 1
            continue

        indicator, created = upsert_canonical_indicator(
            db,
            normalized,
            feed=feed,
            feed_slug=feed.slug,
            feed_name=feed.name,
        )
        ingested_count += 1
        if created:
            created_count += 1
        else:
            deduped_count += 1

        correlate_indicator_with_events(db, indicator)
        alerts_raised += len(evaluate_alert_rules_for_indicator(db, indicator, feed.slug))
        index_indicator_document(db, indicator)
        publish_high_severity_indicator(indicator)

    feed.last_polled_at = now
    feed.last_status = "healthy"
    feed.last_error = None
    feed.total_ingested = (feed.total_ingested or 0) + ingested_count
    db.commit()

    return {
        "feed_slug": feed.slug,
        "processed": ingested_count,
        "created": created_count,
        "deduplicated": deduped_count,
        "skipped": skipped_count,
        "alerts_raised": alerts_raised,
        "polled_at": now.isoformat(),
    }


def poll_all_enabled_feeds(db: Session) -> List[Dict[str, Any]]:
    feeds = db.execute(select(Feed).where(Feed.enabled.is_(True))).scalars().all()
    results = []
    for feed in feeds:
        results.append(run_feed_ingestion(db, feed))
    return results
