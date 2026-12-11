from app.services.ingestion.base import RawFeedRecord
from app.services.ingestion.dedup import upsert_canonical_indicator
from app.services.ingestion.normalizer import (
    canonicalize_value,
    normalize_record,
    parse_csv_payload,
    parse_json_payload,
    parse_stix_bundle,
)


def test_canonicalize_refangs_and_normalizes():
    assert canonicalize_value("hxxps://Evil-Login[.]TOP/", "url") == "https://Evil-Login.TOP"
    assert canonicalize_value("EVIL.Example.COM.", "domain") == "evil.example.com"
    assert canonicalize_value("cve-2024-3400", "cve") == "CVE-2024-3400"


def test_parse_csv_json_and_stix_bundles():
    csv_raw = "# comment\nindicator,type,confidence,tags\n185.220.101.4,ip,90,emotet|c2\n"
    csv_recs = parse_csv_payload(csv_raw)
    assert len(csv_recs) == 1
    assert csv_recs[0].value == "185.220.101.4"

    stix_bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--123",
                "pattern": "[domain-name:value = 'bad-c2.example.org']",
                "labels": ["c2"],
                "confidence": 88,
            }
        ],
    }
    stix_recs = parse_stix_bundle(stix_bundle)
    assert len(stix_recs) == 1
    assert normalize_record(stix_recs[0])["type"] == "domain"

    json_recs = parse_json_payload(
        {"data": [{"ipAddress": "194.26.135.72", "abuseConfidenceScore": 91}]}
    )
    assert len(json_recs) == 1
    assert normalize_record(json_recs[0])["type"] == "ip"


def test_deduplication_merges_overlapping_feeds_with_provenance(db_session):
    rec1 = normalize_record(
        RawFeedRecord(value="203.0.113.55", type="ip", confidence=80, tlp="green", category="c2")
    )
    rec2 = normalize_record(
        RawFeedRecord(value="203.0.113.55", type="ip", confidence=92, tlp="amber", category="c2")
    )
    ind1, created1 = upsert_canonical_indicator(
        db_session, rec1, feed_slug="feed-a", feed_name="Feed A"
    )
    ind2, created2 = upsert_canonical_indicator(
        db_session, rec2, feed_slug="feed-b", feed_name="Feed B"
    )
    db_session.commit()

    assert created1 is True
    assert created2 is False
    assert ind1.id == ind2.id
    assert ind2.tlp == "amber"  # escalated to stricter TLP
    assert len(ind2.sources) == 2
