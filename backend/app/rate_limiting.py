import math
import threading
import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings
from app.db import SessionLocal
from app.models import AuditLog


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(
        self,
        client: str,
        now: float,
        rules: list[tuple[str, int, int]],
    ) -> tuple[bool, int, int, str]:
        with self._lock:
            if len(self._windows) > 10_000:
                self._windows = defaultdict(
                    deque,
                    {
                        key: values
                        for key, values in self._windows.items()
                        if values and now - values[-1] < 86_400
                    },
                )
            checked: list[tuple[tuple[str, str], int, int, str]] = []
            for scope, limit, window in rules:
                key = (client, scope)
                timestamps = self._windows[key]
                while timestamps and timestamps[0] <= now - window:
                    timestamps.popleft()
                checked.append((key, limit, window, scope))

            for key, limit, window, scope in checked:
                timestamps = self._windows[key]
                if len(timestamps) >= limit:
                    retry_after = max(1, math.ceil(timestamps[0] + window - now))
                    return False, limit, retry_after, scope

            for key, _, _, _ in checked:
                self._windows[key].append(now)
            return True, 0, 0, ""

    def clear(self) -> None:
        with self._lock:
            self._windows.clear()


limiter = SlidingWindowLimiter()


def reset_rate_limit_state() -> None:
    limiter.clear()


def _route_template(request: Request) -> str:
    for route in request.app.routes:
        path_regex = getattr(route, "path_regex", None)
        methods = getattr(route, "methods", None)
        if path_regex is not None and methods and request.method in methods and path_regex.match(request.url.path):
            return route.path
    return request.url.path


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if not request.url.path.startswith("/api/"):
            return await call_next(request)

        route = _route_template(request)
        endpoint = f"{request.method} {route}"
        client = request.client.host if request.client else "unknown"
        rules = [
            ("__global_api__", settings.rate_limit_global_limit, settings.rate_limit_window_seconds),
        ]
        configured = settings.rate_limit_rules.get(endpoint)
        if configured:
            rules.append((endpoint, configured["limit"], configured["window_seconds"]))

        allowed, limit, retry_after, scope = limiter.check(client, time.monotonic(), rules)
        if not allowed:
            with SessionLocal() as db:
                db.add(AuditLog(
                    event_type="rate_limit.exceeded",
                    detail=f"endpoint={endpoint}; scope={scope}; limit={limit}; retry_after={retry_after}",
                ))
                db.commit()
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests"},
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)
