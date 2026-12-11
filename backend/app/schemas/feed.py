from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class FeedOut(BaseModel):
    id: str
    name: str
    slug: str
    transport: str
    url: str
    taxii_collection_id: Optional[str] = None
    poll_interval_minutes: int
    enabled: bool
    default_tlp: str
    source_reliability: int
    has_api_key: bool = False
    last_polled_at: Optional[datetime] = None
    last_status: str
    last_error: Optional[str] = None
    total_ingested: int

    model_config = {"from_attributes": True}


class FeedCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(min_length=2, max_length=80, pattern="^[a-z0-9_-]+$")
    transport: str = Field(default="json", pattern="^(json|csv|stix|taxii)$")
    url: str = Field(min_length=8, max_length=500)
    taxii_collection_id: Optional[str] = None
    poll_interval_minutes: int = Field(default=60, ge=5, le=1440)
    api_key: Optional[str] = None
    enabled: bool = True
    default_tlp: str = Field(default="amber", pattern="^(clear|green|amber|red)$")
    source_reliability: int = Field(default=75, ge=0, le=100)


class FeedUpdate(BaseModel):
    enabled: Optional[bool] = None
    poll_interval_minutes: Optional[int] = Field(default=None, ge=5, le=1440)
    default_tlp: Optional[str] = Field(default=None, pattern="^(clear|green|amber|red)$")
    source_reliability: Optional[int] = Field(default=None, ge=0, le=100)
    api_key: Optional[str] = None


class InboundEventCreate(BaseModel):
    source_system: str = Field(default="siem", max_length=64)
    event_type: str = Field(default="network_connection", max_length=64)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    file_hash: Optional[str] = None
    asset_name: str = Field(default="corp-host", max_length=120)
    severity: str = Field(default="medium", pattern="^(critical|high|medium|low)$")
    raw_payload: Optional[Dict[str, Any]] = None


class SearchResponse(BaseModel):
    total: int
    took_ms: int
    engine: str
    facets: Dict[str, List[Dict[str, Any]]]
    items: List[Dict[str, Any]]


class ReportCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    report_type: str = Field(default="executive", pattern="^(executive|incident|threat_brief)$")
    incident_id: Optional[str] = None
    format: str = Field(default="pdf", pattern="^(pdf|json)$")


class ReportOut(BaseModel):
    id: str
    title: str
    report_type: str
    format: str
    status: str
    summary: Optional[Dict[str, Any]] = None
    created_by_id: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class HuntCreate(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    description: Optional[str] = None
    query_dsl: Dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = True


class HuntOut(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    query_dsl: Dict[str, Any]
    owner_id: str
    is_shared: bool
    hit_count: int
    last_run_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}
