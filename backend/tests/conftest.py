import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import get_db
from app.main import create_app
from app.models import Base, Role, Tenant, User
from app.security import create_access_token, hash_password

PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def engine():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def session(engine):
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    db = Session()
    yield db
    db.rollback()
    db.close()


@pytest.fixture
def app(session):
    application = create_app()

    def override_get_db():
        yield session

    application.dependency_overrides[get_db] = override_get_db
    return application


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def tenant_a(session):
    tenant = Tenant(name="Tenant A")
    session.add(tenant)
    session.commit()
    return tenant


@pytest.fixture
def tenant_b(session):
    tenant = Tenant(name="Tenant B")
    session.add(tenant)
    session.commit()
    return tenant


def make_user(session, tenant, email, role, password=PASSWORD):
    user = User(
        tenant_id=tenant.id,
        email=email,
        full_name=email.split("@")[0].title(),
        role=role,
        password_hash=hash_password(password),
    )
    session.add(user)
    session.commit()
    return user


@pytest.fixture
def users(session, tenant_a, tenant_b):
    """One user per role in tenant A, plus an admin in tenant B."""
    result = {
        "admin": make_user(session, tenant_a, "admin@acmetest.com", Role.admin),
        "analyst": make_user(session, tenant_a, "analyst@acmetest.com", Role.analyst),
        "reviewer": make_user(session, tenant_a, "reviewer@acmetest.com", Role.reviewer),
        "viewer": make_user(session, tenant_a, "viewer@acmetest.com", Role.viewer),
        "admin_b": make_user(session, tenant_b, "admin@betatest.com", Role.admin),
    }
    return result


@pytest.fixture
def tokens(users):
    return {
        name: create_access_token(user.id, user.tenant_id, user.role.value)
        for name, user in users.items()
    }


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
