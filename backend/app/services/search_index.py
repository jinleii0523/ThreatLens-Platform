import time
from collections import Counter
from typing import Any, Dict, List, Optional

from elasticsearch import Elasticsearch
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import (
    Indicator,
    IndicatorAttackMapping,
    IndicatorSource,
    IndicatorTag,
    Tag,
)
from app.services.scoring import severity_label_for_score

_es_client: Optional[Elasticsearch] = None
_es_checked = False


def get_es_client() -> Optional[Elasticsearch]:
    global _es_client, _es_checked
    if _es_checked:
        return _es_client
    _es_checked = True
    settings = get_settings()
    try:
        client = Elasticsearch(settings.elasticsearch_url, request_timeout=1.5)
        if client.ping():
            _es_client = client
            ensure_indices(client)
    except Exception:
        _es_client = None
    return _es_client


def ensure_indices(client: Elasticsearch) -> None:
    settings = get_settings()
    if not client.indices.exists(index=settings.elasticsearch_index_indicators):
        client.indices.create(
            index=settings.elasticsearch_index_indicators,
            mappings={
                "properties": {
                    "id": {"type": "keyword"},
                    "value": {"type": "text", "fields": {"raw": {"type": "keyword"}}},
                    "type": {"type": "keyword"},
                    "severity_score": {"type": "integer"},
                    "confidence": {"type": "integer"},
                    "tlp": {"type": "keyword"},
                    "status": {"type": "keyword"},
                    "category": {"type": "keyword"},
                    "country_code": {"type": "keyword"},
                    "tags": {"type": "keyword"},
                    "sources": {"type": "keyword"},
                    "attack_techniques": {"type": "keyword"},
                    "last_seen": {"type": "date"},
                }
            },
        )


def _build_indicator_doc(db: Session, indicator: Indicator) -> Dict[str, Any]:
    tags = (
        db.execute(
            select(Tag.name)
            .join(IndicatorTag, IndicatorTag.tag_id == Tag.id)
            .where(IndicatorTag.indicator_id == indicator.id)
        )
        .scalars()
        .all()
    )
    sources = (
        db.execute(
            select(IndicatorSource.feed_slug).where(
                IndicatorSource.indicator_id == indicator.id
            )
        )
        .scalars()
        .all()
    )
    techniques = (
        db.execute(
            select(IndicatorAttackMapping.technique_id).where(
                IndicatorAttackMapping.indicator_id == indicator.id
            )
        )
        .scalars()
        .all()
    )
    return {
        "id": indicator.id,
        "value": indicator.value,
        "type": indicator.type,
        "severity_score": indicator.severity_score,
        "severity_label": severity_label_for_score(indicator.severity_score),
        "confidence": indicator.confidence,
        "tlp": indicator.tlp,
        "status": indicator.status,
        "category": indicator.category,
        "country_code": indicator.country_code,
        "asn": indicator.asn,
        "sightings_count": indicator.sightings_count,
        "tags": list(tags),
        "sources": list(sources),
        "attack_techniques": list(techniques),
        "last_seen": indicator.last_seen.isoformat() if indicator.last_seen else None,
    }


def index_indicator_document(db: Session, indicator: Indicator) -> None:
    """Project canonical indicator into Elasticsearch for sub-second faceted search."""
    client = get_es_client()
    if client is None:
        return
    try:
        settings = get_settings()
        doc = _build_indicator_doc(db, indicator)
        client.index(index=settings.elasticsearch_index_indicators, id=indicator.id, document=doc)
    except Exception:
        pass


def faceted_search(
    db: Session,
    *,
    q: Optional[str] = None,
    ioc_type: Optional[str] = None,
    status: Optional[str] = None,
    tlp: Optional[str] = None,
    category: Optional[str] = None,
    source: Optional[str] = None,
    tag: Optional[str] = None,
    technique: Optional[str] = None,
    min_score: int = 0,
    max_score: int = 100,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    """Execute full-text and faceted search via Elasticsearch (with SQL fallback)."""
    started = time.perf_counter()
    client = get_es_client()
    if client is not None:
        try:
            settings = get_settings()
            must: List[Dict[str, Any]] = []
            filters: List[Dict[str, Any]] = [
                {"range": {"severity_score": {"gte": min_score, "lte": max_score}}}
            ]
            if q:
                must.append(
                    {
                        "multi_match": {
                            "query": q,
                            "fields": ["value^3", "tags^2", "category", "attack_techniques", "asn"],
                            "fuzziness": "AUTO",
                        }
                    }
                )
            if ioc_type:
                filters.append({"term": {"type": ioc_type}})
            if status:
                filters.append({"term": {"status": status}})
            if tlp:
                filters.append({"term": {"tlp": tlp}})
            if category:
                filters.append({"term": {"category": category}})
            if source:
                filters.append({"term": {"sources": source}})
            if tag:
                filters.append({"term": {"tags": tag.lower()}})
            if technique:
                filters.append({"term": {"attack_techniques": technique.upper()}})

            res = client.search(
                index=settings.elasticsearch_index_indicators,
                query={"bool": {"must": must or [{"match_all": {}}], "filter": filters}},
                aggs={
                    "by_type": {"terms": {"field": "type", "size": 10}},
                    "by_category": {"terms": {"field": "category", "size": 10}},
                    "by_tlp": {"terms": {"field": "tlp", "size": 5}},
                    "by_source": {"terms": {"field": "sources", "size": 12}},
                },
                sort=[{"severity_score": {"order": "desc"}}],
                from_=offset,
                size=limit,
            )
            hits = res["hits"]["hits"]
            total = res["hits"]["total"]["value"]
            aggs = res.get("aggregations", {})
            facets = {
                k: [{"key": b["key"], "count": b["doc_count"]} for b in aggs.get(k, {}).get("buckets", [])]
                for k in ("by_type", "by_category", "by_tlp", "by_source")
            }
            took_ms = int((time.perf_counter() - started) * 1000)
            return {
                "total": total,
                "took_ms": took_ms,
                "engine": "elasticsearch",
                "facets": facets,
                "items": [h["_source"] for h in hits],
            }
        except Exception:
            pass

    # Deterministic SQL fallback
    stmt = select(Indicator).where(
        Indicator.severity_score >= min_score,
        Indicator.severity_score <= max_score,
    )
    if ioc_type:
        stmt = stmt.where(Indicator.type == ioc_type)
    if status:
        stmt = stmt.where(Indicator.status == status)
    if tlp:
        stmt = stmt.where(Indicator.tlp == tlp)
    if category:
        stmt = stmt.where(Indicator.category == category)
    if q:
        like_q = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Indicator.value.ilike(like_q),
                Indicator.category.ilike(like_q),
                Indicator.notes.ilike(like_q),
                Indicator.asn.ilike(like_q),
            )
        )

    rows = db.execute(stmt.order_by(Indicator.severity_score.desc())).scalars().all()
    docs = [_build_indicator_doc(db, ind) for ind in rows]

    if source:
        docs = [d for d in docs if source in d["sources"]]
    if tag:
        docs = [d for d in docs if tag.lower() in d["tags"]]
    if technique:
        docs = [d for d in docs if technique.upper() in d["attack_techniques"]]

    type_counts = Counter(d["type"] for d in docs)
    cat_counts = Counter(d["category"] for d in docs)
    tlp_counts = Counter(d["tlp"] for d in docs)
    src_counts = Counter(s for d in docs for s in d["sources"])

    facets = {
        "by_type": [{"key": k, "count": v} for k, v in type_counts.most_common(10)],
        "by_category": [{"key": k, "count": v} for k, v in cat_counts.most_common(10)],
        "by_tlp": [{"key": k, "count": v} for k, v in tlp_counts.most_common(5)],
        "by_source": [{"key": k, "count": v} for k, v in src_counts.most_common(12)],
    }
    took_ms = int((time.perf_counter() - started) * 1000)
    return {
        "total": len(docs),
        "took_ms": took_ms,
        "engine": "postgresql-fallback",
        "facets": facets,
        "items": docs[offset : offset + limit],
    }
