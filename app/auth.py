"""Passwords and login tokens (JWT).

Register stores a password hash, never the password itself.
Login returns a signed token. The client sends it back with every request
as `Authorization: Bearer <token>`, and get_current_user() checks it.
"""

import hashlib
import hmac
import os
import secrets
import time

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database import User, get_db

# The key that signs tokens. Set JWT_SECRET in production. Without it a new
# random key is made on every start, so there is never a secret in the code;
# the only cost is that old tokens stop working after a restart.
JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(32)
JWT_ALGORITHM = "HS256"
TOKEN_LIFETIME_SECONDS = 30 * 60  # short, so a stolen token is useful only briefly

bearer = HTTPBearer(auto_error=False)


# ---------- Passwords ----------

def hash_password(password: str) -> str:
    """Return 'salt$hash'.

    scrypt is slow on purpose, so guessing passwords from a stolen database
    is expensive. The random salt makes equal passwords give different hashes.
    """
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
    # compare_digest takes the same time whether the first or the last byte
    # differs, so response time does not leak how close a guess was.
    return hmac.compare_digest(digest.hex(), digest_hex)


# Checked when the username does not exist, so a login attempt takes the same
# time for a real and an unknown username.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


# ---------- Tokens ----------

def create_token(user_id: int) -> str:
    now = int(time.time())
    claims = {"sub": str(user_id), "iat": now, "exp": now + TOKEN_LIFETIME_SECONDS}
    return jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    """FastAPI dependency: return the logged-in user or raise 401."""
    unauthorized = HTTPException(
        status_code=401,
        detail="Missing or invalid token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise unauthorized

    try:
        # algorithms=[...] is fixed here on purpose. If the token could choose
        # its own algorithm, an attacker could send one signed with "none".
        # decode() also checks the signature and the expiry time.
        claims = jwt.decode(
            credentials.credentials,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "exp"]},
        )
        user_id = int(claims["sub"])
    except (jwt.InvalidTokenError, ValueError):
        raise unauthorized

    user = db.get(User, user_id)
    if user is None:  # the account was deleted after the token was issued
        raise unauthorized
    return user
