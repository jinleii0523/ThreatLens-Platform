from tests.conftest import auth_headers


def test_end_to_end_triage_enrich_escalate_report_and_refresh(client):
    # 1. Login & refresh rotation
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "priya.nair@threatlens.sec", "password": "ThreatLensAnalyst!2026"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    ref_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert ref_resp.status_code == 200
    # Old refresh token is revoked after rotation
    replay_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert replay_resp.status_code == 401

    # 2. Faceted Search
    search_resp = client.get("/api/v1/search?q=185.220.101.4", headers=headers)
    assert search_resp.status_code == 200
    assert search_resp.json()["total"] >= 1
    ind_id = search_resp.json()["items"][0]["id"]

    # 3. One-click Enrich
    enrich_resp = client.post(f"/api/v1/indicators/{ind_id}/enrich", headers=headers)
    assert enrich_resp.status_code == 200
    assert enrich_resp.json()["severity_score"] >= 70

    # 4. Triage & Escalate Alert
    alerts = client.get("/api/v1/alerts", headers=headers).json()["items"]
    assert len(alerts) >= 1
    alert_id = alerts[0]["id"]

    ack_resp = client.patch(
        f"/api/v1/alerts/{alert_id}",
        headers=headers,
        json={"status": "acknowledged"},
    )
    assert ack_resp.status_code == 200
    assert ack_resp.json()["status"] == "acknowledged"

    esc_resp = client.post(
        f"/api/v1/alerts/{alert_id}/escalate",
        headers=headers,
        json={"incident_title": "E2E Escalated C2 Incident"},
    )
    assert esc_resp.status_code == 201
    inc_id = esc_resp.json()["id"]

    # 5. Generate PDF Report
    rep_resp = client.post(
        "/api/v1/reports",
        headers=headers,
        json={"title": "E2E Incident Brief", "report_type": "incident", "incident_id": inc_id, "format": "pdf"},
    )
    assert rep_resp.status_code == 201
    rep_id = rep_resp.json()["id"]
    dl_resp = client.get(f"/api/v1/reports/{rep_id}/download", headers=headers)
    assert dl_resp.status_code == 200
    assert dl_resp.headers["content-type"] == "application/pdf"

    # 6. Observability endpoints
    assert client.get("/health").status_code == 200
    assert client.get("/ready").status_code == 200
    assert client.get("/metrics").status_code == 200
