import time
from collections import defaultdict, deque
from dataclasses import dataclass
from backend.config import get_settings

try:
    import redis  # type: ignore
except ImportError:
    redis = None  # type: ignore

_MAX_TRACKED_IPS = 10000

@dataclass
class RateLimitDecision:
    allowed: bool
    remaining: int
    retry_after_seconds: int
    backend_used: str

class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._memory_buckets: dict[str, deque[float]] = defaultdict(deque)
        self._redis_client = None
        self._redis_checked = False

    def _get_redis(self):
        if self._redis_checked:
            return self._redis_client
        self._redis_checked = True
        settings = get_settings()
        if not settings.REDIS_URL or redis is None:
            return None
        try:
            client = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1.0)
            client.ping()
            self._redis_client = client
        except Exception:
            self._redis_client = None
        return self._redis_client

    def reset(self) -> None:
        self._memory_buckets.clear()

    def _evict_stale_buckets(self, window_start: float) -> None:
        if len(self._memory_buckets) < _MAX_TRACKED_IPS:
            return
        stale_ips = [
            ip for ip, dq in self._memory_buckets.items() if not dq or dq[-1] <= window_start
        ]
        for ip in stale_ips:
            self._memory_buckets.pop(ip, None)
        if len(self._memory_buckets) >= _MAX_TRACKED_IPS:
            self._memory_buckets.clear()

    def check_ip(self, client_ip: str) -> RateLimitDecision:
        settings = get_settings()
        limit = settings.RATE_LIMIT_REQUESTS
        window = settings.RATE_LIMIT_WINDOW_SECONDS
        now = time.time()
        window_start = now - window

        r_client = self._get_redis()
        if r_client is not None:
            try:
                key = f"aegis:rl:{client_ip}"
                pipe = r_client.pipeline()
                pipe.zremrangebyscore(key, 0, window_start)
                pipe.zadd(key, {f"{now}": now})
                pipe.zcard(key)
                pipe.expire(key, window)
                _, _, current_count, _ = pipe.execute()
                if int(current_count) > limit:
                    return RateLimitDecision(False, 0, window, "redis")
                return RateLimitDecision(True, max(0, limit - int(current_count)), 0, "redis")
            except Exception:
                self._redis_client = None

        self._evict_stale_buckets(window_start)
        bucket = self._memory_buckets[client_ip]
        while bucket and bucket[0] <= window_start:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = max(1, int(window - (now - bucket[0])))
            return RateLimitDecision(False, 0, retry_after, "memory")

        bucket.append(now)
        return RateLimitDecision(True, max(0, limit - len(bucket)), 0, "memory")

rate_limiter = SlidingWindowRateLimiter()
