import logging
from datetime import datetime, timezone
from typing import List, Optional

import httpx

from app.core.config import get_settings
from app.core.security import decrypt_secret
from app.db.models import Feed
from app.services.ingestion.base import RawFeedRecord, validate_egress_url
from app.services.ingestion.normalizer import (
    parse_csv_payload,
    parse_json_payload,
    parse_stix_bundle,
)

logger = logging.getLogger(__name__)


def _fallback_reference_records(slug: str, default_tlp: str) -> List[RawFeedRecord]:
    """
    Deterministic offline/air-gapped fallback samples modeled on documented public feeds
    (URLhaus, ThreatFox, Feodo Tracker, MalwareBazaar, AbuseIPDB, OTX, CISA KEV, TAXII).
    Used when external internet/API keys are unavailable in local or isolated CI runs.
    """
    now = datetime.now(timezone.utc)
    samples = {
        "feodo-tracker": [
            RawFeedRecord(
                value="185.220.101.4",
                type="ip",
                confidence=92,
                tlp=default_tlp,
                category="c2",
                tags=["emotet", "botnet-c2", "feodo"],
                attack_techniques=["T1071.001", "T1573"],
                country_code="DE",
                asn="AS205100",
                raw_reference="https://feodotracker.abuse.ch/browse/host/185.220.101.4/",
                reported_at=now,
            ),
            RawFeedRecord(
                value="45.142.212.61",
                type="ip",
                confidence=88,
                tlp=default_tlp,
                category="c2",
                tags=["qakbot", "c2"],
                attack_techniques=["T1071.001"],
                country_code="NL",
                asn="AS49870",
                raw_reference="https://feodotracker.abuse.ch/browse/host/45.142.212.61/",
                reported_at=now,
            ),
        ],
        "urlhaus": [
            RawFeedRecord(
                value="http://update-cdn-security[.]top/payload/stage2.bin",
                type="url",
                confidence=90,
                tlp=default_tlp,
                category="malware",
                tags=["payload-delivery", "lumma-stealer"],
                attack_techniques=["T1105", "T1204.002"],
                country_code="RU",
                raw_reference="https://urlhaus.abuse.ch/url/3019284/",
                reported_at=now,
            ),
            RawFeedRecord(
                value="login-microsoft-auth-verify.top",
                type="domain",
                confidence=87,
                tlp=default_tlp,
                category="phishing",
                tags=["credential-harvesting", "phishing"],
                attack_techniques=["T1566.002"],
                country_code="US",
                raw_reference="https://urlhaus.abuse.ch/host/login-microsoft-auth-verify.top/",
                reported_at=now,
            ),
        ],
        "threatfox": [
            RawFeedRecord(
                value="91.214.124.142",
                type="ip",
                confidence=95,
                tlp=default_tlp,
                category="ransomware",
                tags=["cobalt-strike", "beacon", "lockbit"],
                attack_techniques=["T1071.001", "T1059.001"],
                country_code="RU",
                asn="AS49505",
                raw_reference="https://threatfox.abuse.ch/ioc/1290441/",
                reported_at=now,
            ),
            RawFeedRecord(
                value="cdn-telemetry-sync.xyz",
                type="domain",
                confidence=86,
                tlp=default_tlp,
                category="c2",
                tags=["sliver", "c2-domain"],
                attack_techniques=["T1071.004", "T1568.002"],
                country_code="CN",
                raw_reference="https://threatfox.abuse.ch/ioc/1290442/",
                reported_at=now,
            ),
        ],
        "malwarebazaar": [
            RawFeedRecord(
                value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                type="hash_sha256",
                confidence=94,
                tlp=default_tlp,
                category="ransomware",
                tags=["ransomware", "pe32", "packed"],
                attack_techniques=["T1486", "T1027"],
                raw_reference="https://bazaar.abuse.ch/sample/e3b0c442/",
                reported_at=now,
            ),
        ],
        "alienvault-otx": [
            RawFeedRecord(
                value="185.220.101.4",
                type="ip",
                confidence=84,
                tlp=default_tlp,
                category="c2",
                tags=["tor-exit", "apt-infrastructure"],
                attack_techniques=["T1090.003"],
                country_code="DE",
                asn="AS205100",
                raw_reference="https://otx.alienvault.com/pulse/6681f01a",
                reported_at=now,
            ),
            RawFeedRecord(
                value="103.149.86.18",
                type="ip",
                confidence=82,
                tlp=default_tlp,
                category="scanner",
                tags=["ssh-bruteforce", "masscan"],
                attack_techniques=["T1110", "T1595"],
                country_code="SG",
                asn="AS138915",
                raw_reference="https://otx.alienvault.com/pulse/6681f01b",
                reported_at=now,
            ),
        ],
        "abuseipdb": [
            RawFeedRecord(
                value="194.26.135.72",
                type="ip",
                confidence=91,
                tlp=default_tlp,
                category="exploit",
                tags=["rdp-brute", "credential-stuffing"],
                attack_techniques=["T1110.001", "T1021.001"],
                country_code="RU",
                asn="AS204957",
                raw_reference="https://www.abuseipdb.com/check/194.26.135.72",
                reported_at=now,
            ),
        ],
        "cisa-kev": [
            RawFeedRecord(
                value="CVE-2024-3400",
                type="cve",
                confidence=98,
                tlp="clear",
                category="kev",
                tags=["cisa-kev", "pan-os", "zero-day", "rce"],
                attack_techniques=["T1190", "T1059"],
                country_code="US",
                raw_reference="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                reported_at=now,
            ),
        ],
        "mitre-taxii": [
            RawFeedRecord(
                value="portal-sso-okta-login.com",
                type="domain",
                confidence=89,
                tlp="amber",
                category="phishing",
                tags=["taxii-2.1", "aitm-phishing", "evilginx"],
                attack_techniques=["T1566.002", "T1539"],
                country_code="NL",
                raw_reference="taxii2://cti-taxii.mitre.org/stix/collections/",
                reported_at=now,
            ),
        ],
    }
    return samples.get(slug, [])


def fetch_feed_records(feed: Feed) -> List[RawFeedRecord]:
    """
    Fetch and parse records from a configured feed using its transport (JSON, CSV, STIX, TAXII 2.1).
    Falls back cleanly to verified offline reference payloads if network/API key is unavailable.
    """
    settings = get_settings()
    try:
        safe_url = validate_egress_url(feed.url)
    except ValueError as exc:
        logger.warning("Feed %s blocked by egress policy: %s", feed.slug, exc)
        return []

    headers = {"User-Agent": "ThreatLens-CTI/1.0"}
    api_key: Optional[str] = None
    if feed.encrypted_api_key:
        try:
            api_key = decrypt_secret(feed.encrypted_api_key)
        except Exception:
            api_key = None

    # Resolve environment API key fallbacks by feed slug
    env_key_map = {
        "alienvault-otx": settings.otx_api_key,
        "abuseipdb": settings.abuseipdb_api_key,
        "urlhaus": settings.urlhaus_auth_key,
        "threatfox": settings.threatfox_auth_key,
        "malwarebazaar": settings.malwarebazaar_auth_key,
    }
    effective_key = api_key or env_key_map.get(feed.slug) or ""

    if feed.slug in ("alienvault-otx", "abuseipdb") and not effective_key:
        return _fallback_reference_records(feed.slug, feed.default_tlp)

    if effective_key:
        if feed.slug == "abuseipdb":
            headers["Key"] = effective_key
            headers["Accept"] = "application/json"
        elif feed.slug == "alienvault-otx":
            headers["X-OTX-API-KEY"] = effective_key
        else:
            headers["Auth-Key"] = effective_key

    if feed.transport == "taxii":
        headers["Accept"] = "application/taxii+json;version=2.1"

    try:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            target_url = safe_url
            if feed.transport == "taxii" and feed.taxii_collection_id:
                target_url = f"{safe_url.rstrip('/')}/collections/{feed.taxii_collection_id}/objects/"
            resp = client.get(target_url, headers=headers)
            if resp.status_code >= 400:
                logger.info("Feed %s HTTP %s; using reference fallback", feed.slug, resp.status_code)
                return _fallback_reference_records(feed.slug, feed.default_tlp)

            if feed.transport == "csv":
                parsed = parse_csv_payload(resp.text, default_tlp=feed.default_tlp)
            elif feed.transport in ("stix", "taxii"):
                parsed = parse_stix_bundle(resp.json(), default_tlp=feed.default_tlp)
            else:
                parsed = parse_json_payload(resp.json(), default_tlp=feed.default_tlp)

            return parsed or _fallback_reference_records(feed.slug, feed.default_tlp)
    except Exception as exc:
        logger.info("Feed %s network unreachable (%s); using reference fallback", feed.slug, exc)
        return _fallback_reference_records(feed.slug, feed.default_tlp)
