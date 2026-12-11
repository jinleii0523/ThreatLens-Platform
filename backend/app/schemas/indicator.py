from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class IndicatorSourceOut(BaseModel):
    feed_slug: str
    feed_name: str
    source_confidence: int
    raw_reference: Optional[str] = None
    reported_at: datetime

    model_config = {"from_attributes": True}


class EnrichmentOut(BaseModel):
    id: str
    provider: str
    category: str
    verdict: str
    confidence: int
    data: Dict[str, Any]
    fetched_at: datetime

    model_config = {"from_attributes": True}


class RelationshipOut(BaseModel):
    id: str
    source_indicator_id: str
    target_indicator_id: str
    target_value: Optional[str] = None
    target_type: Optional[str] = None
    relationship_type: str
    confidence: int


class IndicatorOut(BaseModel):
    id: str
    value: str
    type: str
    severity_score: int
    severity_label: str = "medium"
    confidence: int
    tlp: str
    status: str
    category: str
    country_code: Optional[str] = None
    asn: Optional[str] = None
    ttl_days: int
    expires_at: Optional[datetime] = None
    first_seen: datetime
    last_seen: datetime
    sightings_count: int
    notes: Optional[str] = None
    score_breakdown: Optional[Dict[str, Any]] = None
    tags: List[str] = Field(default_factory=list)
    attack_techniques: List[str] = Field(default_factory=list)
    sources: List[IndicatorSourceOut] = Field(default_factory=list)
    enrichments: List[EnrichmentOut] = Field(default_factory=list)
    relationships: List[RelationshipOut] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class IndicatorCreate(BaseModel):
    value: str = Field(min_length=2, max_length=1024)
    type: str = Field(
        pattern="^(ip|domain|url|hash_md5|hash_sha1|hash_sha256|email|cve)$"
    )
    confidence: int = Field(default=75, ge=0, le=100)
    tlp: str = Field(default="amber", pattern="^(clear|green|amber|red)$")
    category: str = Field(default="malware", max_length=64)
    ttl_days: int = Field(default=90, ge=1, le=3650)
    notes: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    attack_techniques: List[str] = Field(default_factory=list)


class IndicatorUpdate(BaseModel):
    tlp: Optional[str] = Field(default=None, pattern="^(clear|green|amber|red)$")
    status: Optional[str] = Field(
        default=None, pattern="^(active|expired|whitelisted|under_review)$"
    )
    ttl_days: Optional[int] = Field(default=None, ge=1, le=3650)
    notes: Optional[str] = None
    tags: Optional[List[str]] = None
    attack_techniques: Optional[List[str]] = None


class RelationshipCreate(BaseModel):
    target_indicator_id: str
    relationship_type: str = Field(
        pattern="^(resolves-to|communicates-with|drops|attributed-to|related-to)$"
    )
    confidence: int = Field(default=80, ge=0, le=100)
