from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.models import User
from app.schemas import LoginToken
from app.security import create_access_token, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=LoginToken)
def login(
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
    request: Request = None,
) -> LoginToken:
    user = db.scalar(select(User).where(User.email == form.username))
    if user is None or not user.is_active or not verify_password(
        form.password, user.password_hash
    ):
        audit(
            db,
            action="login_failed",
            tenant_id=user.tenant_id if user else None,
            actor_id=user.id if user else None,
            details={"email": form.username},
            ip_address=request.client.host if request and request.client else None,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    audit(
        db,
        action="login_succeeded",
        tenant_id=user.tenant_id,
        actor_id=user.id,
        ip_address=request.client.host if request and request.client else None,
    )
    db.commit()
    token = create_access_token(user.id, user.tenant_id, user.role.value)
    return LoginToken(access_token=token)
