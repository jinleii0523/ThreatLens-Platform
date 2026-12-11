from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AlertRuleOut(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    min_severity: int
    indicator_types: List[str]
    categories: List[str]
    feed_slugs: List[str]
    route_to_user_id: Optional[str] = None
    enabled: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class AlertRuleCreate(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    description: Optional[str] = None
    min_severity: int = Field(default=70, ge=0, le=100)
    indicator_types: List[str] = Field(default_factory=list)
    categories: List[str] = Field(default_factory=list)
    feed_slugs: List[str] = Field(default_factory=list)
    route_to_user_id: Optional[str] = None
    enabled: bool = True


class AlertOut(BaseModel):
    id: str
    title: str
    description: str
    indicator_id: Optional[str] = None
    indicator_value: Optional[str] = None
    indicator_type: Optional[str] = None
    rule_id: Optional[str] = None
    severity_score: int
    severity_label: str
    status: str
    assignee_id: Optional[str] = None
    assignee_name: Optional[str] = None
    correlation_count: int
    extra_metadata: Optional[Dict[str, Any]] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AlertUpdate(BaseModel):
    status: Optional[str] = Field(
        default=None, pattern="^(new|acknowledged|in_progress|resolved|closed)$"
    )
    assignee_id: Optional[str] = None
    note: Optional[str] = None


class EscalateAlertRequest(BaseModel):
    incident_id: Optional[str] = None
    incident_title: Optional[str] = Field(default=None, min_length=3, max_length=255)
    kill_chain_stage: str = Field(default="Command and Control", max_length=64)
