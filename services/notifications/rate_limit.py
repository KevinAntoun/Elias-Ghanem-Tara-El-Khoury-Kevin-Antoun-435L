"""Rate limiting and throttling for the Notification service (Sprint II).

Author: Elias Ghanem (professional enhancement for Service 8).

A sliding-window limiter allows at most N requests per W seconds for each
caller on a protected endpoint. The caller is the authenticated identity
(the JWT user ID, or the verified internal service name), so the decorator
is applied after authentication. Rejected requests receive HTTP 429 with a
Retry-After header; every response carries X-RateLimit-Limit and
X-RateLimit-Remaining.

Limits are configured with environment variables in the form "N/W":
    NOTIFICATIONS_RATE_LIMIT_CREATE   POST /notifications        (default 30/60)
    NOTIFICATIONS_RATE_LIMIT_SEARCH   GET /notifications/search  (default 20/60)

Request history is kept in memory per application instance, so several
instances behind a load balancer would each apply their own limit.
"""

import math
import os
import threading
import time
from collections import deque
from functools import wraps

from flask import current_app, jsonify, make_response

from shared.auth import current_user
from shared.internal_auth import current_notification_service

DEFAULT_LIMITS = {"CREATE": "30/60", "SEARCH": "20/60"}


def parse_limit(value):
    """Parse "N/W" into (requests, window seconds); both must be positive."""
    try:
        requests_text, window_text = value.split("/")
        requests, window = int(requests_text), int(window_text)
    except (AttributeError, ValueError):
        raise ValueError(f"Rate limit must look like N/W (for example 30/60), not {value!r}.") from None
    if requests <= 0 or window <= 0:
        raise ValueError("Rate limit request count and window must be positive.")
    return requests, window


def configured_limit(name):
    """Read NOTIFICATIONS_RATE_LIMIT_<name>, falling back to the default."""
    return parse_limit(os.getenv(f"NOTIFICATIONS_RATE_LIMIT_{name}", DEFAULT_LIMITS[name]))


class SlidingWindowLimiter:
    """Thread-safe in-memory sliding window of request times per key."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._hits = {}
        self._lock = threading.Lock()

    def hit(self, key, limit, window):
        """Record one request; return (allowed, remaining, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                return False, 0, max(1, math.ceil(hits[0] + window - now))
            hits.append(now)
            return True, limit - len(hits), 0


def _limiter():
    """One limiter per Flask application, so separate apps never share counts."""
    return current_app.extensions.setdefault("notifications_rate_limiter", SlidingWindowLimiter())


def _caller():
    service = current_notification_service()
    if service:
        return f"service:{service}"
    return f"user:{current_user()['id']}"


def rate_limited(name):
    """Limit the decorated (already authenticated) view by configured name."""
    def decorator(view_function):
        @wraps(view_function)
        def wrapper(*args, **kwargs):
            limit, window = configured_limit(name)
            allowed, remaining, retry_after = _limiter().hit((name, _caller()), limit, window)
            if not allowed:
                response = jsonify({
                    "status": "error",
                    "message": f"Rate limit exceeded: at most {limit} requests per {window} seconds. "
                               f"Retry after {retry_after} seconds.",
                })
                response.status_code = 429
                response.headers["Retry-After"] = str(retry_after)
            else:
                response = make_response(view_function(*args, **kwargs))
            response.headers["X-RateLimit-Limit"] = str(limit)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
            return response
        return wrapper
    return decorator
