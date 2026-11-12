import pytest

from tests.conftest import auth_header

# (role, expected status) for each protected endpoint.
CREATE_USER_MATRIX = [
    ("admin", 201),
    ("analyst", 403),
    ("reviewer", 403),
    ("viewer", 403),
]

CREATE_PROJECT_MATRIX = [
    ("admin", 201),
    ("analyst", 201),
    ("reviewer", 403),
    ("viewer", 403),
]

LIST_USERS_MATRIX = [
    ("admin", 200),
    ("analyst", 403),
    ("reviewer", 403),
    ("viewer", 403),
]

LIST_PROJECTS_MATRIX = [
    ("admin", 200),
    ("analyst", 200),
    ("reviewer", 200),
    ("viewer", 200),
]


def new_user_payload():
    return {
        "email": "newuser@acmetest.com",
        "password": "a-very-long-password",
        "full_name": "New User",
        "role": "reviewer",
    }


@pytest.mark.parametrize("role,expected", CREATE_USER_MATRIX)
def test_create_user_permissions(client, tokens, role, expected):
    resp = client.post(
        "/api/users", json=new_user_payload(), headers=auth_header(tokens[role])
    )
    assert resp.status_code == expected


@pytest.mark.parametrize("role,expected", LIST_USERS_MATRIX)
def test_list_users_permissions(client, tokens, role, expected):
    resp = client.get("/api/users", headers=auth_header(tokens[role]))
    assert resp.status_code == expected


@pytest.mark.parametrize("role,expected", CREATE_PROJECT_MATRIX)
def test_create_project_permissions(client, tokens, role, expected):
    resp = client.post(
        "/api/projects",
        json={"name": "Q4 Board Review"},
        headers=auth_header(tokens[role]),
    )
    assert resp.status_code == expected


@pytest.mark.parametrize("role,expected", LIST_PROJECTS_MATRIX)
def test_list_projects_permissions(client, tokens, role, expected):
    resp = client.get("/api/projects", headers=auth_header(tokens[role]))
    assert resp.status_code == expected


def test_endpoints_require_authentication(client):
    for method, path in [
        ("post", "/api/users"),
        ("get", "/api/users"),
        ("post", "/api/projects"),
        ("get", "/api/projects"),
    ]:
        resp = getattr(client, method)(path)
        assert resp.status_code == 401, f"{method.upper()} {path}"


def test_admin_can_create_reviewer(client, tokens):
    resp = client.post(
        "/api/users", json=new_user_payload(), headers=auth_header(tokens["admin"])
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["role"] == "reviewer"
    assert body["email"] == "newuser@acmetest.com"


def test_duplicate_email_rejected(client, tokens, users):
    resp = client.post(
        "/api/users",
        json={
            "email": users["reviewer"].email,
            "password": "a-very-long-password",
            "role": "viewer",
        },
        headers=auth_header(tokens["admin"]),
    )
    assert resp.status_code == 409
