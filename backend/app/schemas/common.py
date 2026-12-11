from typing import Generic, List, Optional, TypeVar
from pydantic import BaseModel, Field

T = TypeVar("T")


class ErrorEnvelope(BaseModel):
    """Uniform error response shape required by PRD Section 10.4."""

    error_code: str
    message: str
    correlation_id: str = "-"


class PageMeta(BaseModel):
    total: int
    page: int = 1
    page_size: int = 25
    total_pages: int = 1


class PaginatedResponse(BaseModel, Generic[T]):
    items: List[T]
    meta: PageMeta


class MessageResponse(BaseModel):
    message: str
    detail: Optional[str] = Field(default=None)
