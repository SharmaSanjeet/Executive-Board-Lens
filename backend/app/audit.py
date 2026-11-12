from sqlalchemy.orm import Session

from app.models import AuditLog


def audit(
    db: Session,
    *,
    action: str,
    tenant_id: str | None = None,
    actor_id: str | None = None,
    entity: str | None = None,
    entity_id: str | None = None,
    details: dict | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        tenant_id=tenant_id,
        actor_id=actor_id,
        action=action,
        entity=entity,
        entity_id=entity_id,
        details=details or {},
        ip_address=ip_address,
    )
    db.add(entry)
    return entry
