
import os
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt
from pwdlib import PasswordHash
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from backend.database import get_user_by_email

# Production must always use a configured, strong JWT secret.
DEFAULT_LOCAL_SECRET = (
    "LOCAL-DEV-ONLY-change-this-secret-key-before-deployment-2026"
)

IS_PRODUCTION = (
    os.getenv("RENDER", "").lower() == "true"
    or os.getenv("ENVIRONMENT", "").lower() == "production"
)

SECRET_KEY = os.getenv("JWT_SECRET_KEY")

if IS_PRODUCTION:
    if not SECRET_KEY:
        raise RuntimeError("JWT_SECRET_KEY must be configured in production.")
    if len(SECRET_KEY) < 32:
        raise RuntimeError("JWT_SECRET_KEY must be at least 32 characters.")
else:
    SECRET_KEY = SECRET_KEY or DEFAULT_LOCAL_SECRET

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

password_hash = PasswordHash.recommended()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    return password_hash.verify(password, hashed_password)


def create_access_token(user_id: int, role: str) -> str:
    expires = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": str(user_id),
        "role": role,
        "exp": expires
    }

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired login session",
        headers={"WWW-Authenticate": "Bearer"}
    )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        user_id = int(payload.get("sub"))

    except (JWTError, TypeError, ValueError):
        raise credentials_error

    user = get_user_by_email(user_id=user_id)

    if not user or not user["is_active"]:
        raise credentials_error

    return user


def require_admin(current_user=Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required"
        )

    return current_user
