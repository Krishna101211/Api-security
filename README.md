# Secure URL Shortener API

A small REST API that turns a long URL into a short one and redirects visitors
to the original address. Users log in with a JWT, and only the user who created
a link can see its details or delete it.

**Stack:** Python, FastAPI, SQLAlchemy, Pydantic, PyJWT, SQLite, pytest.

## Run it

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements.txt
```

```bash
.venv/bin/uvicorn app.main:app --reload
```

Open <http://localhost:8000/docs> to try every endpoint in the browser.

Run the tests:

```bash
.venv/bin/python -m pytest -v
```

Two things to know:

- Tokens are signed with the key in the `JWT_SECRET` environment variable. If
  it is not set, a random key is made on every start, so logins stop working
  after a restart. That is fine for a demo; set the variable for real use.
- If you ran an older version of this project, delete `shortener.db` once. The
  tables changed (users were added) and the old file does not have them.

## The code: five small files

| File | Lines | What is in it |
| --- | --- | --- |
| `app/main.py` | ~230 | The 6 endpoints, the Pydantic models, the error handlers |
| `app/auth.py` | ~95 | Password hashing, creating and checking JWTs |
| `app/security.py` | ~75 | `validate_url()` and `generate_short_code()` |
| `app/rate_limiter.py` | ~60 | The rate limiter |
| `app/database.py` | ~45 | Database connection, the `users` and `short_urls` tables |

Tests are in `tests/test_api.py`.

## Endpoints

| Method | Path | Who can call it | What it does | Success | Errors |
| --- | --- | --- | --- | --- | --- |
| POST | `/api/register` | Anyone | Create an account | 201 | 409 username taken, 422, 429 |
| POST | `/api/login` | Anyone | Get a token | 200 | 401 wrong username or password, 422, 429 |
| POST | `/api/shorten` | Logged-in user | Create a short link | 201 | 401, 422 invalid URL, 429 |
| GET | `/api/urls/{code}` | Owner of the link | Link details and click count | 200 | 401, 403 not your link, 404, 429 |
| DELETE | `/api/urls/{code}` | Owner of the link | Delete the link | 204 | 401, 403, 404, 429 |
| GET | `/{code}` | Anyone | Redirect to the original URL | 307 | 404 unknown code, 429 |

A logged-in request carries the header `Authorization: Bearer <token>`.

## How it works

```
POST /api/login {"username": "alice", "password": "..."}
   1. rate limiter    too many attempts from this IP?    -> 429
   2. check the password against the stored hash         -> 401
   3. return a signed token, valid for 30 minutes        -> 200

POST /api/shorten {"url": "https://example.com/very/long/path"}
   1. rate limiter    too many requests from this IP?    -> 429
   2. check the token: signature and expiry              -> 401
   3. validate_url()  is the URL safe?                   -> 422
   4. generate a random 7-character code
   5. save (code, url, owner) in the database
   6. return the short URL                               -> 201

GET /api/urls/aZ3kP9x
   1. rate limiter                                       -> 429
   2. check the token                                    -> 401
   3. look the code up, not found?                       -> 404
   4. is the caller the owner of this link?              -> 403
   5. return the details                                 -> 200

GET /aZ3kP9x
   1. rate limiter                                       -> 429
   2. look the code up in the database, not found?       -> 404
   3. clicks = clicks + 1
   4. redirect to the stored URL                         -> 307
```

## The six security features

### 1. Authentication (who are you?): `app/auth.py`

- **Passwords** are stored as a salted scrypt hash, never as text. scrypt is
  slow on purpose, so guessing passwords from a stolen database is expensive.
- **Login** returns a JWT: a small signed piece of JSON holding the user id and
  an expiry time. The server checks the signature on every request, so it does
  not need to store sessions.
- **The algorithm is fixed** to HS256 when a token is checked. A token cannot
  choose its own algorithm, so an unsigned token (`alg: none`) is rejected.
- **Tokens live 30 minutes**, so a stolen one is useful only briefly.
- **Login gives one answer** for a wrong password and for an unknown username,
  so it does not reveal which usernames exist.
- **The signing key** comes from an environment variable, not from the code.

### 2. Authorization (is this yours?): `find_owned()` in `app/main.py`

Being logged in is not enough. Every link stores its `owner_id`, and the
details and delete endpoints compare it with the user from the token:

```python
if record.owner_id != user.id:
    raise HTTPException(status_code=403, detail="You do not own this short URL")
```

Without this check, user B could read or delete user A's link just by putting
A's code in the URL. That mistake is called **broken object level
authorization (BOLA)** and it is number 1 in the OWASP API Security Top 10.
The tests `test_another_user_cannot_read_the_link` and
`test_another_user_cannot_delete_the_link` prove it is closed.

The owner of a new link is taken from the token, never from the request body,
so nobody can create a link in another user's name.

### 3. Input validation: `app/security.py`

A URL is saved only if it passes these checks:

| Check | Rejected example | Why |
| --- | --- | --- |
| Starts with `http://` or `https://` | `javascript:alert(1)`, `file:///etc/passwd` | Other schemes can run scripts or read local files |
| No `user@` part | `https://google.com@evil.com` | Looks like google.com, really opens evil.com |
| No private or internal IP address | `http://localhost`, `http://127.0.0.1`, `http://192.168.1.1` | Blocks the obvious links into internal networks (see Known limits) |
| A real domain name | `https://example`, `not a url` | Malformed input |
| No spaces, tabs, line breaks or control characters | `https://exa<TAB>mple.com` | The address a person reads and the one the browser opens could differ |
| At most 2048 characters | | Limits abuse |

Usernames (3 to 30 letters, digits or underscores) and passwords (8 to 128
characters) are validated too.

### 4. Rate limiting: `app/rate_limiter.py`

For each IP address the limiter remembers the times of recent requests. When
the limit for the last 60 seconds is reached, the next request gets
**429 Too Many Requests**.

| Action | Limit per minute | Why |
| --- | --- | --- |
| Login | 5 | This is where passwords get guessed |
| Register | 5 | Stops mass account creation |
| Create a link | 10 | Stops spam |
| Read, delete, redirect | 60 | Normal use |

Once per window the limiter drops every IP with no recent request, so its
memory does not grow forever.

### 5. SQL injection prevention: `find_by_code()` in `app/main.py`

No SQL text is built from user input. Queries are written with SQLAlchemy:

```python
select(ShortURL).where(ShortURL.short_code == short_code)
```

SQLAlchemy sends `SELECT ... WHERE short_code = ?` and the value separately.
The database treats the value only as data, so input like `' OR '1'='1`
cannot change the query.

### 6. Error handling: `app/main.py`

- Known problems return a clear status code and message: 401, 403, 404, 409,
  422, 429.
- Anything unexpected is caught by one handler. The details go to the server
  log; the client only sees `{"detail": "Internal server error"}`.

### Not an open redirect

An open redirect is an endpoint like `/redirect?to=https://anything` that
sends visitors wherever the request says. Here the destination is never taken
from the request. It comes from the database, and only validated URLs are
stored there.

## OWASP API Security Top 10 (2023)

| Risk | What this project does |
| --- | --- |
| API1 Broken Object Level Authorization | Owner check in `find_owned()` on every read and delete |
| API2 Broken Authentication | Salted scrypt hashes, short-lived JWT, fixed algorithm, login rate limit, one login error message |
| API3 Broken Object Property Level Authorization | Response models list the returned fields, so the password hash never leaves the server; the owner is set from the token, not from the body |
| API4 Unrestricted Resource Consumption | Rate limits per IP, length limits on URLs and passwords, limiter memory is cleaned up |
| API7 Server Side Request Forgery | The server never opens the stored URL itself; private IP addresses are refused anyway |
| API8 Security Misconfiguration | Internal errors are never shown to the client; no secret in the code |

SQL injection is not a separate item in the 2023 API list (it was API8 in the
2019 list), but it is covered by feature 5.

Not relevant here: API5 (there are no admin functions) and API10 (the API
calls no other APIs). Not covered: API6 (abuse of business flows by bots) and
API9 (managing old API versions).

## Known limits

- **The URL check reads text, it does not ask DNS.** A public domain name can
  point to a private address: `localtest.me` resolves to 127.0.0.1 and is
  accepted. The risk is small here because the server only redirects and never
  opens the URL itself. A service that fetches URLs would have to resolve the
  name and check the resulting IP.
- **Rate limits live in memory and count per IP.** They reset on restart, are
  not shared between servers, and behind a proxy every user would appear to
  have the proxy's IP.
- **There is no logout.** A token works until it expires (30 minutes). Ending
  it earlier needs a list of cancelled tokens on the server.
- **No HTTPS in this demo.** Tokens and passwords must travel over HTTPS in
  real use.

## What I would improve for production

- Store rate limit counters in Redis, so they survive restarts and are shared between servers.
- Add refresh tokens and a way to cancel a token (logout).
- Use PostgreSQL instead of SQLite.
- Check URLs against a list of known malicious sites.
- Resolve the domain name and check the IP it points to.
