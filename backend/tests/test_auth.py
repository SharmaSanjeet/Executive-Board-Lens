from app.security import create_access_token, decode_access_token


def test_login_success(client, users, session):
    resp = client.post(
        "/api/auth/login", data={"username": "admin@acmetest.com", "password": "correct-horse-battery-staple"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    payload = decode_access_token(body["access_token"])
    assert payload["sub"] == users["admin"].id
    assert payload["role"] == "admin"


def test_login_wrong_password(client, users):
    resp = client.post(
        "/api/auth/login", data={"username": "admin@acmetest.com", "password": "wrong"}
    )
    assert resp.status_code == 401


def test_login_unknown_email(client, users):
    resp = client.post(
        "/api/auth/login", data={"username": "ghost@acmetest.com", "password": "irrelevant-pass"}
    )
    assert resp.status_code == 401


def test_expired_token_rejected(client, users, monkeypatch):
    class NegativeExpirySettings:
        jwt_secret = "s"
        jwt_algorithm = "HS256"
        jwt_expire_minutes = -1

    monkeypatch.setattr("app.security.get_settings", lambda: NegativeExpirySettings)
    token = create_access_token(users["admin"].id, users["admin"].tenant_id, "admin")
    resp = client.get("/api/projects", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401
