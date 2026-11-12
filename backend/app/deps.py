from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

import jwt as pyjwt
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Role, User
from app.security import decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(token)
    except pyjwt.PyJWTError:
        raise credentials_error
    user = db.get(User, payload.get("sub", ""))
    if user is None or not user.is_active:
        raise credentials_error
    if user.tenant_id != payload.get("tenant_id"):
        raise credentials_error
    return user


def require_roles(*roles: Role):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires role in {[r.value for r in roles]}",
            )
        return user

    return dependency
