"""Tests for every feature. `alice` and `bob` are logged-in users (see conftest.py)."""

import time

import jwt
import pytest
from fastapi.testclient import TestClient

from app import auth
from app.database import get_db
from app.main import app
from app.rate_limiter import RateLimiter
from tests.conftest import PASSWORD

LONG_URL = "https://example.com/products/electronics/mobile/iphone"


def shorten(client, headers, url=LONG_URL):
    return client.post("/api/shorten", json={"url": url}, headers=headers)


# ---------- 1. Create short URL ----------

def test_create_short_url(client, alice):
    response = shorten(client, alice)

    assert response.status_code == 201
    body = response.json()
    assert body["original_url"] == LONG_URL
    assert len(body["short_code"]) == 7
    assert body["short_url"] == "http://localhost:8000/" + body["short_code"]


# ---------- 2. Redirect ----------

def test_redirect_goes_to_original_url(client, alice):
    code = shorten(client, alice).json()["short_code"]

    response = client.get(f"/{code}")  # no token: visitors do not log in

    assert response.status_code == 307
    assert response.headers["location"] == LONG_URL


def test_clicks_are_counted(client, alice):
    code = shorten(client, alice).json()["short_code"]
    client.get(f"/{code}")
    client.get(f"/{code}")

    assert client.get(f"/api/urls/{code}", headers=alice).json()["clicks"] == 2


# ---------- 3. URL validation ----------

@pytest.mark.parametrize("bad_url", [
    "not a url",
    "example.com",                          # no http:// or https://
    "https://example",                      # not a real domain
    "javascript:alert(1)",                  # dangerous scheme
    "file:///etc/passwd",                   # dangerous scheme
    "https://google.com@evil.com",          # really opens evil.com
    "http://localhost/admin",               # internal address
    "http://127.0.0.1/",                    # internal address
    "http://192.168.1.1/",                  # private network
    "http://169.254.169.254/meta-data/",    # cloud metadata service
    "http://[::1]/",                        # localhost in IPv6
    "http://2130706433/",                   # 127.0.0.1 written as one number
    "https://exa\tmple.com/",               # hidden tab inside the domain
    "https://example.com/\r\nX-Injected:1", # line break (header injection attempt)
    "https://example.com/\x00",             # invisible control character
    "https://example.com/" + "a" * 2100,    # too long
])
def test_bad_urls_are_rejected(client, alice, bad_url):
    response = shorten(client, alice, bad_url)
    assert response.status_code == 422


def test_bad_url_gets_a_clear_message(client, alice):
    response = shorten(client, alice, "javascript:alert(1)")
    assert response.json() == {"detail": "URL must start with http:// or https://"}


def test_missing_url_field_is_rejected(client, alice):
    assert client.post("/api/shorten", json={}, headers=alice).status_code == 422


def test_public_ip_address_is_allowed(client, alice):
    assert shorten(client, alice, "https://8.8.8.8/dns").status_code == 201


# ---------- 4. Rate limiting ----------

def test_too_many_requests_returns_429(client, alice):
    for _ in range(10):  # the limit is 10 per minute
        assert shorten(client, alice).status_code == 201

    response = shorten(client, alice)

    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"


def test_rate_limit_is_per_client():
    limiter = RateLimiter(max_requests=2, window_seconds=60)

    assert limiter.is_allowed("1.1.1.1")
    assert limiter.is_allowed("1.1.1.1")
    assert not limiter.is_allowed("1.1.1.1")  # third request is blocked
    assert limiter.is_allowed("2.2.2.2")      # another client is not affected


def test_rate_limiter_forgets_clients_that_went_away(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("app.rate_limiter.time.monotonic", lambda: clock[0])
    limiter = RateLimiter(max_requests=2, window_seconds=60)

    for i in range(500):  # 500 different addresses, one request each
        limiter.is_allowed(f"10.0.0.{i}")
    assert len(limiter.requests) == 500

    clock[0] += 61  # more than one window later
    limiter.is_allowed("1.1.1.1")

    assert list(limiter.requests) == ["1.1.1.1"]  # memory does not grow forever


def test_login_guessing_is_rate_limited(client, alice):
    wrong = {"username": "alice", "password": "wrong-password"}
    # The `alice` fixture already logged in once, so 4 attempts are left.
    for _ in range(4):
        assert client.post("/api/login", json=wrong).status_code == 401

    assert client.post("/api/login", json=wrong).status_code == 429


# ---------- 5. Error handling ----------

def test_unknown_code_returns_404(client):
    response = client.get("/abc1234")
    assert response.status_code == 404
    assert response.json() == {"detail": "Short URL not found"}


def test_internal_errors_are_not_shown_to_the_client(client, alice):
    def broken_db():
        raise RuntimeError("database password is SuperSecret123")

    app.dependency_overrides[get_db] = broken_db
    response = TestClient(app, raise_server_exceptions=False).post(
        "/api/shorten", json={"url": LONG_URL}, headers=alice
    )

    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert "SuperSecret123" not in response.text


# ---------- 6. SQL injection ----------

def test_sql_injection_attempt_does_nothing(client, alice):
    code = shorten(client, alice).json()["short_code"]

    # If this text became part of the SQL, it would match every row.
    response = client.get("/api/urls/' OR '1'='1", headers=alice)

    assert response.status_code == 404
    assert client.get(f"/api/urls/{code}", headers=alice).status_code == 200  # data is still there


# ---------- 7. Accounts and passwords ----------

def test_register_does_not_return_the_password(client):
    response = client.post("/api/register", json={"username": "alice", "password": PASSWORD})

    assert response.status_code == 201
    assert response.json() == {"username": "alice"}


def test_username_can_be_used_only_once(client, alice):
    response = client.post("/api/register", json={"username": "alice", "password": PASSWORD})
    assert response.status_code == 409


@pytest.mark.parametrize("username, password", [
    ("alice", "short"),          # password too short
    ("alice", "x" * 129),        # password too long
    ("al", PASSWORD),            # username too short
    ("alice smith", PASSWORD),   # space in username
    ("alice'--", PASSWORD),      # characters that are not allowed
])
def test_bad_credentials_are_rejected_at_register(client, username, password):
    response = client.post("/api/register", json={"username": username, "password": password})
    assert response.status_code == 422


def test_password_is_stored_as_a_salted_hash():
    first = auth.hash_password(PASSWORD)
    second = auth.hash_password(PASSWORD)

    assert PASSWORD not in first
    assert first != second  # same password, different salt, different hash
    assert auth.verify_password(PASSWORD, first)
    assert not auth.verify_password("wrong-password", first)


def test_login_fails_the_same_way_for_wrong_password_and_unknown_user(client, alice):
    wrong_password = client.post("/api/login", json={"username": "alice", "password": "wrong-password"})
    unknown_user = client.post("/api/login", json={"username": "nobody", "password": "wrong-password"})

    assert wrong_password.status_code == unknown_user.status_code == 401
    # Same body, so the answer does not reveal which usernames exist.
    assert wrong_password.json() == unknown_user.json() == {"detail": "Incorrect username or password"}


# ---------- 8. Tokens (JWT) ----------

def make_token(key=None, algorithm="HS256", lifetime=600):
    """Build a token by hand, the way an attacker would."""
    claims = {"sub": "1", "exp": int(time.time()) + lifetime}
    return jwt.encode(claims, auth.JWT_SECRET if key is None else key, algorithm=algorithm)


def test_no_token_means_401(client):
    response = client.post("/api/shorten", json={"url": LONG_URL})

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_token_signed_with_the_server_key_is_accepted(client, alice):
    # Proves make_token() builds valid tokens, so the rejections below
    # happen for the reason each case names and not because of a typo.
    good = {"Authorization": f"Bearer {make_token()}"}
    assert shorten(client, good).status_code == 201


@pytest.mark.parametrize("bad_token", [
    "not-a-token",
    make_token(key="a-key-the-attacker-made-up-himself-1234"),  # wrong signature
    make_token(lifetime=-10),                                   # expired
    jwt.encode({"sub": "1", "exp": int(time.time()) + 600}, None, algorithm="none"),  # unsigned
])
def test_bad_tokens_are_rejected(client, alice, bad_token):
    response = shorten(client, {"Authorization": f"Bearer {bad_token}"})
    assert response.status_code == 401


# ---------- 9. Only the owner can see or delete a link ----------

def test_owner_can_read_and_delete_their_link(client, alice):
    code = shorten(client, alice).json()["short_code"]

    assert client.get(f"/api/urls/{code}", headers=alice).status_code == 200
    assert client.delete(f"/api/urls/{code}", headers=alice).status_code == 204
    assert client.get(f"/{code}").status_code == 404  # the link is gone


def test_another_user_cannot_read_the_link(client, alice, bob):
    code = shorten(client, alice).json()["short_code"]

    response = client.get(f"/api/urls/{code}", headers=bob)

    assert response.status_code == 403
    assert LONG_URL not in response.text  # nothing about the link leaks


def test_another_user_cannot_delete_the_link(client, alice, bob):
    code = shorten(client, alice).json()["short_code"]

    assert client.delete(f"/api/urls/{code}", headers=bob).status_code == 403
    assert client.get(f"/{code}").status_code == 307  # the link still works


def test_link_details_need_a_login(client, alice):
    code = shorten(client, alice).json()["short_code"]

    assert client.get(f"/api/urls/{code}").status_code == 401
    assert client.delete(f"/api/urls/{code}").status_code == 401
