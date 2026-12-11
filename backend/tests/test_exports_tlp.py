from tests.conftest import auth_headers


def test_tlp_red_excluded_from_standard_exports(client):
    admin_headers = auth_headers(client, "admin@threatlens.sec", "ThreatLensAdmin!2026")
    hunter_headers = auth_headers(client, "mei.tan@threatlens.sec", "ThreatLensHunt!2026")

    # Create a TLP:RED indicator as Admin
    create_resp = client.post(
        "/api/v1/indicators",
        headers=admin_headers,
        json={
            "value": "198.51.100.77",
            "type": "ip",
            "confidence": 95,
            "tlp": "red",
            "category": "apt",
            "tags": ["restricted-source"],
        },
    )
    assert create_resp.status_code == 201

    # Threat Hunter requests STIX export even asking for max_tlp=red -> capped at amber!
    stix_resp = client.get("/api/v1/export/stix?max_tlp=red", headers=hunter_headers)
    assert stix_resp.status_code == 200
    bundle = stix_resp.json()
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert bundle["x_tlp_ceiling"] == "AMBER"
    assert bundle["x_tlp_excluded_count"] >= 1
    assert all("198.51.100.77" not in str(obj.get("pattern", "")) for obj in bundle["objects"])

    # CSV export also honours TLP ceiling
    csv_resp = client.get("/api/v1/export/csv?max_tlp=amber", headers=hunter_headers)
    assert csv_resp.status_code == 200
    assert "198.51.100.77" not in csv_resp.text
