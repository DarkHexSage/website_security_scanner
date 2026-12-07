"""Tiny in-memory sliding-window rate limiter (single process, no extra deps)."""
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from config import settings

_hits: dict[str, deque] = defaultdict(deque)
_lock = threading.Lock()


def limit_auth(request: Request) -> None:
    """FastAPI dependency: N auth attempts per minute per client IP."""
    ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    window = 60.0
    with _lock:
        q = _hits[ip]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= settings.AUTH_ATTEMPTS_PER_MINUTE:
            raise HTTPException(status_code=429, detail="Too many attempts. Try again in a minute.")
        q.append(now)
        if len(_hits) > 10000:  # keep memory bounded
            for k in [k for k, v in _hits.items() if not v]:
                del _hits[k]
