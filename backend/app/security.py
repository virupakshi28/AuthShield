
from datetime import datetime, timedelta, timezone
import uuid

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db import get_db
from app.models import User

bearer_scheme = HTTPBearer()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    ).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(
        password.encode("utf-8"),
        password_hash.encode("utf-8")
    )


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(
        minutes=settings.access_token_minutes
    )

    return jwt.encode(
        {
            "sub": str(user.id),
            "role": user.role,
            "exp": expires,
            "iat": now,
            "jti": str(uuid.uuid4()),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "tv": getattr(user, "token_version", 0),
        },
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db)
) -> User:

    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired credentials",
        headers={"WWW-Authenticate": "Bearer"}
    )

    token = credentials.credentials

    try:
        payload = None
        for secret in (settings.jwt_secret, *settings.previous_jwt_secrets):
            try:
                payload = jwt.decode(
                    token,
                    secret,
                    algorithms=[settings.jwt_algorithm],
                    audience=settings.jwt_audience,
                    issuer=settings.jwt_issuer,
                    options={"require": ["exp", "sub", "iss", "aud", "iat", "jti", "tv"]},
                )
                break
            except jwt.PyJWTError:
                continue
        if payload is None:
            raise credentials_error
        user_id = int(payload["sub"])

    except (KeyError, TypeError, ValueError, jwt.PyJWTError):
        raise credentials_error

    user = db.get(User, user_id)

    if user is None or not getattr(user, "is_active", True):
        raise credentials_error
    if int(payload.get("tv", -1)) != getattr(user, "token_version", 0):
        raise credentials_error

    return user


def require_roles(*roles: str):
    def check(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role"
            )
        return user

    return check
