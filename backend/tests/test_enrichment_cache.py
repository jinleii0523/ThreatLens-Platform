import time
from tests.conftest import auth_headers


def test_enrichment_cache_hit_and_latency(client):
    headers = auth_headers(client, "priya.nair@threatlens.sec", "ThreatLensAnalyst!2026")

    # Cold IP lookup
    r1 = client.get("/api/v1/reputation/ip/185.220.101.4", headers=headers)
    assert r1.status_code == 200
    assert r1.json()["cached"] is False

    # Warm cached lookup (< 300ms target)
    start = time.perf_counter()
    r2 = client.get("/api/v1/reputation/ip/185.220.101.4", headers=headers)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert r2.status_code == 200
    assert r2.json()["cached"] is True
    assert elapsed_ms < 300

    # Domain & Hash endpoints
    r_dom = client.get("/api/v1/domains/login-microsoft-auth-verify.top/analysis", headers=headers)
    assert r_dom.status_code == 200
    assert r_dom.json()["analysis"]["verdict"] == "malicious"

    r_hash = client.get(
        "/api/v1/hash/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        headers=headers,
    )
    assert r_hash.status_code == 200
    assert "detection_ratio" in r_hash.json()["analysis"]
