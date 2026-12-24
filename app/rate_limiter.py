"""A simple rate limiter.

For each client IP we remember the times of its recent requests.
A request is allowed only if fewer than `max_requests` happened in the
last `window_seconds`. Otherwise the client gets HTTP 429.
"""

import threading
import time

from fastapi import HTTPException, Request


class RateLimiter:
    def __init__(self, max_requests: int, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: dict[str, list[float]] = {}  # IP -> request times
        self.last_cleanup = time.monotonic()
        self.lock = threading.Lock()  # requests run in several threads

    def is_allowed(self, client_ip: str) -> bool:
        now = time.monotonic()
        with self.lock:
            self.forget_old_clients(now)

            # Keep only the requests made inside the time window.
            recent = [t for t in self.requests.get(client_ip, []) if now - t < self.window_seconds]

            allowed = len(recent) < self.max_requests
            if allowed:
                recent.append(now)

            self.requests[client_ip] = recent
            return allowed

    def forget_old_clients(self, now: float) -> None:
        """Once per window, drop every IP that has no recent request.

        Without this the dictionary would keep one entry for every IP ever
        seen, and an attacker using many addresses could fill the memory.
        """
        if now - self.last_cleanup < self.window_seconds:
            return
        self.last_cleanup = now
        for ip in list(self.requests):
            times = self.requests[ip]
            if not times or now - times[-1] >= self.window_seconds:
                del self.requests[ip]

    def __call__(self, request: Request):
        """FastAPI runs this before the endpoint (see Depends in main.py)."""
        if not self.is_allowed(request.client.host):
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Please try again later.",
                headers={"Retry-After": str(self.window_seconds)},
            )
