import math
import re
import threading
import time
import ipaddress
from collections import defaultdict, deque
from functools import lru_cache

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
redis_limiter = None
AI_RATE_LIMIT_CEILINGS = {
    "GET /api/scans/{scan_id}/report.pdf": (20, 60),
    "GET /api/scans/{scan_id}/report.json": (20, 60),
    "POST /api/scans/{scan_id}/assistant": (10, 60),
}

if settings.rate_limit_backend == "redis":
    try:
        import redis
        redis_limiter = redis.Redis.from_url(
            settings.rate_limit_redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
    except ImportError as exc:
        raise RuntimeError(
            "redis is required when RATE_LIMIT_BACKEND=redis"
        ) from exc


def reset_rate_limit_state() -> None:
    limiter.clear()
    if redis_limiter is not None:
        try:
            keys = list(redis_limiter.scan_iter(match="authshield:rate-limit:*"))
            if keys:
                redis_limiter.delete(*keys)
        except Exception:
            pass


REDIS_SLIDING_WINDOW_SCRIPT = """
local now = tonumber(ARGV[#ARGV - 2])
local count = tonumber(ARGV[#ARGV - 1])
local prefix = ARGV[#ARGV]
for i = 1, count do
    local key = KEYS[i]
    local limit = tonumber(ARGV[(i - 1) * 3 + 1])
    local window = tonumber(ARGV[(i - 1) * 3 + 2])
    local cutoff = now - window
    redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
    local cardinality = redis.call('ZCARD', key)
    if cardinality >= limit then
        local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
        local retry_after = math.max(1, math.ceil(tonumber(oldest[2]) + window - now))
        return {1, limit, retry_after, i}
    end
end
for i = 1, count do
    local key = KEYS[i]
    local window = tonumber(ARGV[(i - 1) * 3 + 2])
    local sequence = redis.call('INCR', prefix .. ':sequence')
    redis.call('ZADD', key, now, tostring(sequence))
    redis.call('PEXPIRE', key, math.ceil(window * 1000))
end
return {0, 0, 0, 0}
"""


def _redis_check(
    client: str,
    now: float,
    rules: list[tuple[str, int, int]],
) -> tuple[bool, int, int, str]:
    if redis_limiter is None:
        return limiter.check(client, now, rules)
    keys = [
        f"authshield:rate-limit:{client}:{scope}"
        for scope, _limit, _window in rules
    ]
    args: list = []
    for _scope, limit, window in rules:
        args.extend([limit, window, 0])
    args.extend([now, len(rules), f"authshield:rate-limit:{client}"])
    try:
        result = redis_limiter.eval(
            REDIS_SLIDING_WINDOW_SCRIPT,
            len(keys),
            *keys,
            *args,
        )
    except Exception:
        # Redis failures must fail closed rather than disable rate limiting.
        raise RuntimeError("Shared rate-limit backend is unavailable")
    denied, limit, retry_after, rule_index = result
    if denied:
        scope = rules[int(rule_index) - 1][0]
        return False, int(limit), int(retry_after), scope
    return True, 0, 0, ""


@lru_cache(maxsize=256)
def _path_pattern(path: str) -> re.Pattern[str]:
    parts = re.split(r"({[^{}]+})", path)
    pattern = "".join(
        "[^/]+" if part.startswith("{") and part.endswith("}") else re.escape(part)
        for part in parts
    )
    return re.compile(f"^{pattern}$")


def _route_template(request: Request) -> str:
    for route in request.app.routes:
        path_regex = getattr(route, "path_regex", None)
        methods = getattr(route, "methods", None)
        if path_regex is not None and methods and request.method in methods and path_regex.match(request.url.path):
            return route.path
    paths = request.app.openapi().get("paths", {})
    method = request.method.lower()
    if method in paths.get(request.url.path, {}):
        return request.url.path
    for path, operations in paths.items():
        if method in operations and _path_pattern(path).match(request.url.path):
            return path
    return request.url.path


def _ip_is_trusted(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(
        parsed.version == network.version and parsed in network
        for network in settings.trusted_proxy_networks
    )


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    if not peer or not _ip_is_trusted(peer):
        return peer or "unknown"

    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        return peer

    chain = [item.strip() for item in forwarded.split(",") if item.strip()]
    if not chain:
        return peer

    for address in reversed(chain):
        if not _ip_is_trusted(address):
            return address
    return chain[0]


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if not request.url.path.startswith("/api/"):
            return await call_next(request)

        route = _route_template(request)
        endpoint = f"{request.method} {route}"
        client = client_ip(request)
        rules = [
            ("__global_api__", settings.rate_limit_global_limit, settings.rate_limit_window_seconds),
        ]
        configured = settings.rate_limit_rules.get(endpoint)
        ceiling = AI_RATE_LIMIT_CEILINGS.get(endpoint)
        if ceiling:
            limit, window_seconds = ceiling
            if configured:
                limit = min(limit, configured["limit"])
                window_seconds = min(window_seconds, configured["window_seconds"])
            rules.append((endpoint, limit, window_seconds))
        elif configured:
            rules.append((endpoint, configured["limit"], configured["window_seconds"]))

        now = time.monotonic()
        allowed, limit, retry_after, scope = (
            _redis_check(client, now, rules)
            if redis_limiter is not None
            else limiter.check(client, now, rules)
        )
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
