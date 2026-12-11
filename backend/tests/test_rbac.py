from tests.conftest import auth_headers


def test_rbac_permission_matrix_enforced_server_side(client):
    exec_headers = auth_headers(client, "rachel.adeyemi@threatlens.sec", "ThreatLensCISO!2026")
    analyst_headers = auth_headers(client, "priya.nair@threatlens.sec", "ThreatLensAnalyst!2026")
    hunter_headers = auth_headers(client, "mei.tan@threatlens.sec", "ThreatLensHunt!2026")
    eng_headers = auth_headers(client, "alex.rivera@threatlens.sec", "ThreatLensEng!2026")
    admin_headers = auth_headers(client, "admin@threatlens.sec", "ThreatLensAdmin!2026")

    # Executive can view analytics & generate reports, cannot search or configure feeds or manage users
    assert client.get("/api/v1/analytics/overview", headers=exec_headers).status_code == 200
    assert client.get("/api/v1/search", headers=exec_headers).status_code == 403
    assert client.post("/api/v1/feeds", headers=exec_headers, json={}).status_code == 403
    assert client.get("/api/v1/users", headers=exec_headers).status_code == 403

    # SOC Analyst cannot manage users or configure feeds
    assert client.get("/api/v1/users", headers=analyst_headers).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=analyst_headers).status_code == 403

    # Threat Hunter cannot whitelist/expire indicators (object-level limited edit check)
    inds = client.get("/api/v1/indicators", headers=hunter_headers).json()["items"]
    assert len(inds) > 0
    ind_id = inds[0]["id"]
    assert (
        client.patch(
            f"/api/v1/indicators/{ind_id}",
            headers=hunter_headers,
            json={"status": "whitelisted"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/indicators/{ind_id}",
            headers=hunter_headers,
            json={"notes": "Pivoted during hunt", "tags": ["hunt-verified"]},
        ).status_code
        == 200
    )

    # Security Engineer can view audit logs & list feeds, cannot manage users
    assert client.get("/api/v1/audit-logs", headers=eng_headers).status_code == 200
    assert client.get("/api/v1/users", headers=eng_headers).status_code == 403

    # Admin can manage users
    assert client.get("/api/v1/users", headers=admin_headers).status_code == 200
