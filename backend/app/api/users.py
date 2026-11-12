from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import require_roles
from app.models import Role, User
from app.schemas import UserCreate, UserOut
from app.security import hash_password

router = APIRouter(prefix="/api/users", tags=["users"])


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    actor: User = Depends(require_roles(Role.admin)),
    db: Session = Depends(get_db),
) -> User:
    existing = db.scalar(
        select(User).where(
            User.tenant_id == actor.tenant_id, User.email == payload.email
        )
    )
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already in use")

    user = User(
        tenant_id=actor.tenant_id,
        email=payload.email,
        full_name=payload.full_name,
        role=payload.role,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    db.flush()
    audit(
        db,
        action="user_created",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="user",
        entity_id=user.id,
        details={"email": user.email, "role": user.role.value},
    )
    db.commit()
    db.refresh(user)
    return user


@router.get("", response_model=list[UserOut])
def list_users(
    actor: User = Depends(require_roles(Role.admin)),
    db: Session = Depends(get_db),
) -> list[User]:
    return list(
        db.scalars(select(User).where(User.tenant_id == actor.tenant_id)).all()
    )
