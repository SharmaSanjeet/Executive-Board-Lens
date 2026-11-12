"""Creates the default tenant and admin user. Run after migrations."""
from sqlalchemy import select

from app.config import get_settings
from app.db import SessionLocal
from app.models import Role, Tenant, User
from app.security import hash_password


def bootstrap() -> None:
    settings = get_settings()
    with SessionLocal() as db:
        tenant = db.scalar(select(Tenant).where(Tenant.name == settings.tenant_name))
        if tenant is None:
            tenant = Tenant(name=settings.tenant_name)
            db.add(tenant)
            db.flush()
            print(f"Created tenant: {tenant.name} ({tenant.id})")

        admin = db.scalar(
            select(User).where(User.tenant_id == tenant.id, User.email == settings.admin_email)
        )
        if admin is None:
            admin = User(
                tenant_id=tenant.id,
                email=settings.admin_email,
                full_name="Bootstrap Admin",
                role=Role.admin,
                password_hash=hash_password(settings.admin_password),
            )
            db.add(admin)
            print(f"Created admin user: {admin.email}")
        db.commit()


if __name__ == "__main__":
    bootstrap()
