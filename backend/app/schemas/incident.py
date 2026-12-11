from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class TimelineEntryOut(BaseModel):
    id: str
    incident_id: str
    event_type: str
    summary: str
    details: Optional[Dict[str, Any]] = None
    actor_id: Optional[str] = None
    source: str
    occurred_at: datetime

    model_config = {"from_attributes": True}


class TimelineEntryCreate(BaseModel):
    event_type: str = Field(default="analyst_note", max_length=64)
    summary: str = Field(min_length=3, max_length=500)
    details: Optional[Dict[str, Any]] = None


class IncidentOut(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    status: str
    commander_id: Optional[str] = None
    kill_chain_stage: str
    diamond_model: Optional[Dict[str, Any]] = None
    containment_checklist: List[Dict[str, Any]] = Field(default_factory=list)
    indicator_ids: List[str] = Field(default_factory=list)
    alert_ids: List[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(min_length=5)
    severity: str = Field(default="high", pattern="^(critical|high|medium|low)$")
    kill_chain_stage: str = Field(default="Delivery", max_length=64)
    diamond_model: Optional[Dict[str, Any]] = None
    indicator_ids: List[str] = Field(default_factory=list)
    alert_ids: List[str] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    status: Optional[str] = Field(
        default=None, pattern="^(open|investigating|contained|eradicated|closed)$"
    )
    severity: Optional[str] = Field(default=None, pattern="^(critical|high|medium|low)$")
    kill_chain_stage: Optional[str] = None
    containment_checklist: Optional[List[Dict[str, Any]]] = None
    diamond_model: Optional[Dict[str, Any]] = None
