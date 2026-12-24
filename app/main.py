"""Secure URL Shortener API.

POST   /api/register      create an account
POST   /api/login         get a login token (JWT)
POST   /api/shorten       create a short link            (login needed)
GET    /api/urls/{code}   details and click count        (owner only)
DELETE /api/urls/{code}   delete a short link            (owner only)
GET    /{code}            redirect to the original URL   (public)
"""

import logging
import re

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import (
    DUMMY_HASH,
    TOKEN_LIFETIME_SECONDS,
    create_token,
    get_current_user,
    hash_password,
    verify_password,
)
from app.database import Base, ShortURL, User, engine, get_db
from app.rate_limiter import RateLimiter
from app.security import generate_short_code, validate_url

BASE_URL = "http://localhost:8000"

logger = logging.getLogger("url_shortener")

# Create the tables if they do not exist yet.
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Secure URL Shortener API")

# Login is limited the most strictly: it is where passwords get guessed.
register_limiter = RateLimiter(max_requests=5, window_seconds=60)
login_limiter = RateLimiter(max_requests=5, window_seconds=60)
create_limiter = RateLimiter(max_requests=10, window_seconds=60)
read_limiter = RateLimiter(max_requests=60, window_seconds=60)


# ---------- Request and response shapes (Pydantic) ----------

class Credentials(BaseModel):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def check_username(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", value):
            raise ValueError("Username must be 3 to 30 letters, digits or underscores")
        return value

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        # The upper limit matters too: hashing is slow on purpose, so a
        # huge password would be a cheap way to keep the server busy.
        if not 8 <= len(value) <= 128:
            raise ValueError("Password must be 8 to 128 characters")
        return value


class UserInfo(BaseModel):
    username: str


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = TOKEN_LIFETIME_SECONDS


class URLCreate(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str) -> str:
        return validate_url(value)


class URLInfo(BaseModel):
    short_code: str
    short_url: str
    original_url: str
    clicks: int


def to_info(record: ShortURL) -> URLInfo:
    return URLInfo(
        short_code=record.short_code,
        short_url=f"{BASE_URL}/{record.short_code}",
        original_url=record.original_url,
        clicks=record.clicks,
    )


# ---------- Error handling ----------

@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    """Invalid input: return 422 with a short, clear message."""
    message = exc.errors()[0]["msg"].removeprefix("Value error, ")
    return JSONResponse(status_code=422, content={"detail": message})


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    """Anything unexpected: log the details, show the client nothing internal."""
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


# ---------- Accounts ----------

@app.post("/api/register", response_model=UserInfo, status_code=201, dependencies=[Depends(register_limiter)])
def register(payload: Credentials, db: Session = Depends(get_db)):
    user = User(username=payload.username, password_hash=hash_password(payload.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # The database's unique rule on username is what stops duplicates,
        # so two requests arriving at the same moment cannot both win.
        db.rollback()
        raise HTTPException(status_code=409, detail="Username is already taken")
    return UserInfo(username=user.username)


@app.post("/api/login", response_model=Token, dependencies=[Depends(login_limiter)])
def login(payload: Credentials, db: Session = Depends(get_db)):
    user = db.execute(select(User).where(User.username == payload.username)).scalar_one_or_none()

    # A hash is always checked, even for an unknown username, and both
    # failures give the same answer. So the response does not reveal
    # which usernames exist.
    password_ok = verify_password(payload.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not password_ok:
        raise HTTPException(status_code=401, detail="Incorrect username or password")

    return Token(access_token=create_token(user.id))


# ---------- Short links ----------

def find_by_code(db: Session, short_code: str) -> ShortURL:
    """Load a short link or raise 404.

    SQLAlchemy sends the code to the database as a separate parameter,
    never as part of the SQL text, so SQL injection is not possible.
    """
    record = db.execute(select(ShortURL).where(ShortURL.short_code == short_code)).scalar_one_or_none()
    if record is None:
        raise HTTPException(status_code=404, detail="Short URL not found")
    return record


def find_owned(db: Session, short_code: str, user: User) -> ShortURL:
    """Load a short link, but only for the user who created it.

    Being logged in is not enough. Without this check any user could read or
    delete any other user's link just by changing the code in the URL
    (broken object level authorization, number 1 in the OWASP API Top 10).
    """
    record = find_by_code(db, short_code)
    if record.owner_id != user.id:
        raise HTTPException(status_code=403, detail="You do not own this short URL")
    return record


@app.post("/api/shorten", response_model=URLInfo, status_code=201, dependencies=[Depends(create_limiter)])
def create_short_url(
    payload: URLCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # payload.url has already been validated by URLCreate.
    short_code = generate_short_code()
    # In the very rare case the code is already taken, pick another one.
    while db.execute(select(ShortURL).where(ShortURL.short_code == short_code)).first():
        short_code = generate_short_code()

    # The owner comes from the token, never from the request body,
    # so nobody can create a link in another user's name.
    record = ShortURL(short_code=short_code, original_url=payload.url, owner_id=user.id)
    db.add(record)
    db.commit()
    return to_info(record)


@app.get("/api/urls/{short_code}", response_model=URLInfo, dependencies=[Depends(read_limiter)])
def get_url_info(
    short_code: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return to_info(find_owned(db, short_code, user))


@app.delete("/api/urls/{short_code}", status_code=204, dependencies=[Depends(read_limiter)])
def delete_short_url(
    short_code: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db.delete(find_owned(db, short_code, user))
    db.commit()
    return Response(status_code=204)


@app.get("/{short_code}", dependencies=[Depends(read_limiter)])
def redirect_to_original(short_code: str, db: Session = Depends(get_db)):
    """Redirect to the stored URL. Public: visitors do not log in.

    The destination always comes from our database (validated URLs only),
    never from the request. That is what prevents an "open redirect".
    """
    record = find_by_code(db, short_code)
    record.clicks += 1
    db.commit()
    # 307 = temporary redirect, so browsers always come back to our server.
    return RedirectResponse(url=record.original_url, status_code=307)
