from tests.conftest import auth_headers


def test_inbound_event_correlation_and_incident_timeline(client):
    analyst_headers = auth_headers(client, "priya.nair@threatlens.sec", "ThreatLensAnalyst!2026")

    # Push inbound SIEM event matching seeded C2 IP 185.220.101.4
    resp = client.post(
        "/api/v1/events/ingest",
        headers=analyst_headers,
        json={
            "source_system": "siem-test",
            "event_type": "c2_beacon",
            "dst_ip": "185.220.101.4",
            "asset_name": "hr-laptop-19",
            "severity": "critical",
        },
    )
    assert resp.status_code == 201
    matches = resp.json()["correlated_matches"]
    assert len(matches) >= 1
    assert matches[0]["value"] == "185.220.101.4"
    assert matches[0]["sightings_count"] >= 2

    # Check incidents timeline contains auto-populated correlation entry
    incidents = client.get("/api/v1/incidents", headers=analyst_headers).json()
    assert len(incidents) >= 1
    tl = client.get(
        f"/api/v1/incidents/{incidents[0]['id']}/timeline", headers=analyst_headers
    ).json()
    assert any("correlation" in entry["event_type"] for entry in tl)
