import pytest

from app.core.security import decrypt_secret, encrypt_secret, generate_totp_secret
from app.db.models import AuditLog
from tests.conftest import auth_headers


def test_aes_256_field_encryption_roundtrip():
    secret = "otx-super-secret-api-key-12345"
    encrypted = encrypt_secret(secret)
    assert encrypted != secret
    assert decrypt_secret(encrypted) == secret


def test_account_lockout_and_audit_immutability(client, db_session):
    # 5 failed attempts trigger lockout (429)
    for _ in range(5):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "priya.nair@threatlens.sec", "password": "WrongPassword!"},
        )
        assert r.status_code == 401

    locked = client.post(
        "/api/v1/auth/login",
        json={"email": "priya.nair@threatlens.sec", "password": "ThreatLensAnalyst!2026"},
    )
    assert locked.status_code == 429

    # Verify audit log recorded failures and is append-only
    admin_headers = auth_headers(client, "admin@threatlens.sec", "ThreatLensAdmin!2026")
    logs = client.get("/api/v1/audit-logs?action=auth.login", headers=admin_headers).json()
    assert len(logs) >= 5

    entry = db_session.query(AuditLog).first()
    assert entry is not None
    entry.action = "tampered"
    with pytest.raises(ValueError, match="append-only"):
        db_session.commit()
    db_session.rollback()


def test_mfa_totp_setup_and_ssrf_egress_guard(client):
    import pyotp

    headers = auth_headers(client, "alex.rivera@threatlens.sec", "ThreatLensEng!2026")
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    code = pyotp.TOTP(secret).now()

    verify = client.post("/api/v1/auth/mfa/verify", headers=headers, json={"totp_code": code})
    assert verify.status_code == 200

    # SSRF guard blocks metadata IP on feed creation
    ssrf = client.post(
        "/api/v1/feeds",
        headers=headers,
        json={
            "name": "Evil SSRF Feed",
            "slug": "evil-ssrf",
            "transport": "json",
            "url": "http://169.254.169.254/latest/meta-data/",
        },
    )
    assert ssrf.status_code == 422
    assert generate_totp_secret() != ""
