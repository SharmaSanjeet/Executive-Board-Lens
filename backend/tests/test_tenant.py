from tests.conftest import auth_header


def test_tenant_b_admin_cannot_see_tenant_a_projects(client, tokens, session, tenant_a):
    from app.models import Project

    session.add(Project(tenant_id=tenant_a.id, name="Secret A Project"))
    session.commit()

    resp = client.get("/api/projects", headers=auth_header(tokens["admin_b"]))
    assert resp.status_code == 200
    assert [p["name"] for p in resp.json()] == []


def test_created_project_is_scoped_to_actor_tenant(client, tokens, users):
    resp = client.post(
        "/api/projects",
        json={"name": "B Engagement"},
        headers=auth_header(tokens["admin_b"]),
    )
    assert resp.status_code == 201
    project_id = resp.json()["id"]

    resp_a = client.get("/api/projects", headers=auth_header(tokens["admin"]))
    assert resp_a.status_code == 200
    assert project_id not in [p["id"] for p in resp_a.json()]


def test_created_user_is_scoped_to_actor_tenant(client, tokens, users):
    resp = client.post(
        "/api/users",
        json={"email": "scoped@betatest.com", "password": "a-very-long-password", "role": "viewer"},
        headers=auth_header(tokens["admin_b"]),
    )
    assert resp.status_code == 201

    resp = client.get("/api/users", headers=auth_header(tokens["admin"]))
    assert "scoped@betatest.com" not in [u["email"] for u in resp.json()]
