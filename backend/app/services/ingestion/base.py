import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


@dataclass
class RawFeedRecord:
    """Intermediate representation produced by feed parsers before canonical normalisation."""

    value: str
    type: Optional[str] = None
    confidence: int = 75
    tlp: str = "amber"
    category: str = "malware"
    tags: List[str] = field(default_factory=list)
    attack_techniques: List[str] = field(default_factory=list)
    raw_reference: Optional[str] = None
    country_code: Optional[str] = None
    asn: Optional[str] = None
    reported_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = field(default_factory=dict)


def validate_egress_url(url: str) -> str:
    """Prevent SSRF by blocking private/loopback/link-local/metadata IP targets on feed URLs."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Feed URL missing hostname")
    if host in ("localhost", "127.0.0.1", "::1", "169.254.169.254", "metadata.google.internal"):
        raise ValueError(f"Blocked internal/metadata host: {host}")
    try:
        ip_obj = ipaddress.ip_address(host)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            raise ValueError(f"Blocked non-public IP address: {host}")
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise
    return url.strip()
