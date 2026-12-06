"""rateLimit: fixed windows, with the IETF RateLimit headers."""
import math
import threading
import time

from . import duration, strict
from ..config import ConfigError


def build(block, setup):
    strict(block, {"limit", "window", "key"}, "modules.rateLimit")
    limit = block.get("limit")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ConfigError("modules.rateLimit.limit: must be at least 1")
    length = duration(block.get("window"), "modules.rateLimit.window")
    if not length:
        raise ConfigError("modules.rateLimit.window: required")
    key_by = block.get("key", "ip")
    if key_by not in ("ip", "consumer", "global"):
        raise ConfigError(f"modules.rateLimit.key: {key_by!r} must be ip, consumer or global")
    lock = threading.Lock()
    windows = {}
    policy = f'"default";q={limit};w={int(length)}'

    def rate_limit(ex, next):
        key = "global"
        if key_by == "ip" or (key_by == "consumer" and not ex.state.get("consumer")):
            key = f"ip:{ex.client_ip}"
        elif key_by == "consumer":
            key = f"consumer:{ex.state['consumer']}"
        now = time.monotonic()
        with lock:
            win = windows.get(key)
            if win is None or now - win[0] >= length:
                win = windows[key] = [now, 0]
            win[1] += 1
            count, reset = win[1], win[0] + length - now
        t = math.ceil(reset)
        ex.add_response_header("RateLimit-Policy", policy)
        ex.add_response_header("RateLimit", f'"default";r={max(limit - count, 0)};t={t}')
        if count > limit:
            ex.add_response_header("Retry-After", str(t))
            return ex.problem(429, "Too Many Requests", f"limit of {limit} per {block['window']} reached")
        next()

    return rate_limit
