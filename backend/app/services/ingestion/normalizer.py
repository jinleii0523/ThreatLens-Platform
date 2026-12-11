import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.services.ingestion.base import RawFeedRecord

_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

_STIX_PATTERN_RE = re.compile(
    r"\[(ipv4-addr|ipv6-addr|domain-name|url|email-addr|file:hashes\.'?(MD5|SHA-1|SHA-256)'?)\s*:\s*value\s*=\s*'([^']+)'\]",
    re.IGNORECASE,
)


def infer_indicator_type(value: str, hint: Optional[str] = None) -> Optional[str]:
    """Infer canonical indicator type from value and optional provider hint."""
    cleaned = value.strip()
    if not cleaned:
        return None
    if hint:
        h = hint.strip().lower()
        mapping = {
            "ip": "ip",
            "ipv4": "ip",
            "ipv4-addr": "ip",
            "ipv6": "ip",
            "ip-dst": "ip",
            "ip-src": "ip",
            "domain": "domain",
            "hostname": "domain",
            "domain-name": "domain",
            "url": "url",
            "uri": "url",
            "md5": "hash_md5",
            "hash_md5": "hash_md5",
            "sha1": "hash_sha1",
            "hash_sha1": "hash_sha1",
            "sha256": "hash_sha256",
            "hash_sha256": "hash_sha256",
            "email": "email",
            "email-addr": "email",
            "cve": "cve",
            "vulnerability": "cve",
        }
        if h in mapping:
            return mapping[h]

    if _CVE_RE.match(cleaned):
        return "cve"
    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass
    if cleaned.lower().startswith(("http://", "https://")):
        return "url"
    if _SHA256_RE.match(cleaned):
        return "hash_sha256"
    if _SHA1_RE.match(cleaned):
        return "hash_sha1"
    if _MD5_RE.match(cleaned):
        return "hash_md5"
    if _EMAIL_RE.match(cleaned):
        return "email"
    if _DOMAIN_RE.match(cleaned):
        return "domain"
    return None


def canonicalize_value(value: str, ioc_type: str) -> str:
    """Normalize IOC representation so duplicates across feeds collapse cleanly."""
    v = value.strip()
    # Refang common defanged forms (hxxp, [.])
    v = v.replace("hxxps://", "https://").replace("hxxp://", "http://").replace("[.]", ".")
    if ioc_type in ("domain", "hash_md5", "hash_sha1", "hash_sha256", "email"):
        return v.lower().rstrip(".")
    if ioc_type == "cve":
        return v.upper()
    if ioc_type == "ip":
        return str(ipaddress.ip_address(v))
    if ioc_type == "url":
        return v.rstrip("/")
    return v


def normalize_tlp(tlp: Optional[str], default_tlp: str = "amber") -> str:
    if not tlp:
        return default_tlp
    cleaned = tlp.strip().lower().replace("tlp:", "").replace("tlp_", "")
    if cleaned == "white":
        cleaned = "clear"
    return cleaned if cleaned in ("clear", "green", "amber", "red") else default_tlp


def normalize_record(raw: RawFeedRecord, default_tlp: str = "amber") -> Optional[Dict[str, Any]]:
    """Normalise a RawFeedRecord into canonical schema dict, or return None if invalid."""
    ioc_type = infer_indicator_type(raw.value, raw.type)
    if not ioc_type:
        return None
    try:
        canonical_val = canonicalize_value(raw.value, ioc_type)
    except ValueError:
        return None

    return {
        "value": canonical_val,
        "type": ioc_type,
        "confidence": max(0, min(100, int(raw.confidence))),
        "tlp": normalize_tlp(raw.tlp, default_tlp),
        "category": (raw.category or "malware").strip().lower(),
        "tags": sorted({t.strip().lower() for t in raw.tags if t and t.strip()}),
        "attack_techniques": sorted(
            {t.strip().upper() for t in raw.attack_techniques if t and t.strip()}
        ),
        "raw_reference": raw.raw_reference,
        "country_code": raw.country_code.upper() if raw.country_code else None,
        "asn": raw.asn,
        "reported_at": raw.reported_at or datetime.now(timezone.utc),
    }


def parse_csv_payload(csv_text: str, default_tlp: str = "amber") -> List[RawFeedRecord]:
    """Parse CSV threat feeds (e.g., URLhaus, Feodo Tracker, custom blocklists)."""
    records: List[RawFeedRecord] = []
    cleaned_lines = [line for line in csv_text.splitlines() if line.strip() and not line.startswith("#")]
    if not cleaned_lines:
        return records

    # Detect headered CSV vs single-column IP/URL list
    first = cleaned_lines[0].lower()
    if "," in first and any(k in first for k in ("indicator", "url", "ip", "dst_ip", "ioc", "hash")):
        reader = csv.DictReader(io.StringIO("\n".join(cleaned_lines)))
        for row in reader:
            val = (
                row.get("indicator")
                or row.get("ioc")
                or row.get("url")
                or row.get("dst_ip")
                or row.get("ip_address")
                or row.get("ip")
                or row.get("sha256")
                or row.get("hash")
                or ""
            ).strip()
            if not val:
                continue
            tags = [t.strip() for t in (row.get("tags") or "").split("|") if t.strip()]
            records.append(
                RawFeedRecord(
                    value=val,
                    type=row.get("type"),
                    confidence=int(row.get("confidence") or 80),
                    tlp=row.get("tlp") or default_tlp,
                    category=row.get("threat") or row.get("category") or "malware",
                    tags=tags,
                    raw_reference=row.get("reference") or row.get("urlhaus_link"),
                )
            )
    else:
        for line in cleaned_lines:
            val = line.split(",")[0].strip().strip('"')
            if val:
                records.append(RawFeedRecord(value=val, tlp=default_tlp, confidence=80))
    return records


def parse_stix_bundle(bundle: Dict[str, Any], default_tlp: str = "amber") -> List[RawFeedRecord]:
    """Parse STIX 2.1 bundle objects (indicators, attack-patterns, relationships)."""
    records: List[RawFeedRecord] = []
    objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "indicator":
            continue
        pattern = obj.get("pattern", "")
        match = _STIX_PATTERN_RE.search(pattern)
        if not match:
            continue
        stix_kind, hash_kind, val = match.groups()
        hint = hash_kind if hash_kind else stix_kind
        labels = obj.get("labels") or []
        category = labels[0] if labels else "malware"
        confidence = int(obj.get("confidence") or 75)
        records.append(
            RawFeedRecord(
                value=val,
                type=hint,
                confidence=confidence,
                tlp=default_tlp,
                category=category,
                tags=list(labels),
                raw_reference=obj.get("id"),
            )
        )
    return records


def parse_json_payload(payload: Any, default_tlp: str = "amber") -> List[RawFeedRecord]:
    """Parse generic JSON threat feed or STIX 2.1 bundle."""
    if isinstance(payload, str):
        payload = json.loads(payload)
    if isinstance(payload, dict) and payload.get("type") == "bundle" and "objects" in payload:
        return parse_stix_bundle(payload, default_tlp=default_tlp)
    items = payload if isinstance(payload, list) else payload.get("data") or payload.get("indicators") or []
    records: List[RawFeedRecord] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        val = str(item.get("indicator") or item.get("value") or item.get("ioc") or item.get("ipAddress") or "").strip()
        if not val:
            continue
        records.append(
            RawFeedRecord(
                value=val,
                type=item.get("type") or item.get("ioc_type"),
                confidence=int(item.get("confidence") or item.get("abuseConfidenceScore") or 75),
                tlp=item.get("tlp") or default_tlp,
                category=item.get("category") or item.get("threat_type") or "malware",
                tags=item.get("tags") or [],
                attack_techniques=item.get("attack_techniques") or [],
                country_code=item.get("countryCode") or item.get("country_code"),
                asn=item.get("asn"),
                raw_reference=item.get("reference") or item.get("id"),
            )
        )
    return records
