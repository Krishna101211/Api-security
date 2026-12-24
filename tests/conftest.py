"""Test setup: every test gets an empty in-memory database and fresh rate limits."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app, create_limiter, login_limiter, read_limiter, register_limiter

PASSWORD = "correct-horse-battery"


@pytest.fixture
def client():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    TestSession = sessionmaker(bind=engine)

    def test_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = test_db
    for limiter in (register_limiter, login_limiter, create_limiter, read_limiter):
        limiter.requests.clear()

    # follow_redirects=False lets us look at the redirect response itself.
    yield TestClient(app, follow_redirects=False)

    app.dependency_overrides.clear()


def sign_up(client, username):
    """Register and log in. Returns the header that proves who we are."""
    credentials = {"username": username, "password": PASSWORD}
    assert client.post("/api/register", json=credentials).status_code == 201
    token = client.post("/api/login", json=credentials).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def alice(client):
    return sign_up(client, "alice")


@pytest.fixture
def bob(client):
    return sign_up(client, "bob")
