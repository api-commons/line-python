"""rateLimit: fixed windows, with the IETF RateLimit headers.

A line's own limit is named "default"; limits from its boundary chain
("boundary", "boundary-2", ...) count alongside it, and any one can refuse.
"""
import math
import threading
import time

from . import duration, strict
from ..config import ConfigError
from ..shared import window_start


def build(block, setup):
    limits = []
    if block is not None:
        strict(block, {"limit", "window", "key"}, "modules.rateLimit")
        limit = block.get("limit")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ConfigError("modules.rateLimit.limit: must be at least 1")
        length = duration(block.get("window"), "modules.rateLimit.window")
        if not length:
            raise ConfigError("modules.rateLimit.window: required")
        limits.append({"name": "default", "limit": limit, "window": length, "key": block.get("key", "ip")})
    floor = setup.get("boundary")
    if floor:
        limits += floor["limits"]
    auth = ((setup.get("config") or {}).get("modules") or {}).get("auth")
    if not limits and not (isinstance(auth, dict) and auth.get("apiKey") is not None):
        return None
    for l in limits:
        if l["key"] not in ("ip", "consumer", "global"):
            raise ConfigError(f"rateLimit.key: {l['key']!r} must be ip, consumer or global")
        l["windows"] = {}
    lock = threading.Lock()
    policy = ", ".join(f'"{l["name"]}";q={l["limit"]};w={int(l["window"])}' for l in limits)

    plans = {}  # plan limits, by plan and settings: changed settings count afresh

    def rate_limit(ex, next):
        now = time.monotonic()
        states, over, retry = [], None, 0
        all, pol = limits, policy
        p = ex.state.get("plan_limits")
        if p and p.get("rate"):
            with lock:
                pc = plans.get(p["id"])
                if pc is None:
                    pc = plans[p["id"]] = {**p["rate"], "windows": {}}
            all = limits + [pc]
            pol = ", ".join(x for x in (policy, f'"plan";q={pc["limit"]};w={int(pc["window"])}') if x)
        if not all:
            return next()
        for l in all:
            key = "global"
            if l["key"] == "ip" or (l["key"] == "consumer" and not ex.state.get("consumer")):
                key = f"ip:{ex.client_ip}"
            elif l["key"] == "consumer":
                key = f"consumer:{ex.state['consumer']}"
            if l.get("shared"):
                # counted across the boundary, in clock-aligned windows
                wall = time.time()
                start = window_start(wall, l["window"])
                count = round(l["shared"].add(f"rateLimit/{l['name']}/{key}", l["window"], start, 1))
                reset = start + l["window"] - wall
            else:
                with lock:
                    win = l["windows"].get(key)
                    if win is None or now - win[0] >= l["window"]:
                        win = l["windows"][key] = [now, 0]
                    win[1] += 1
                    count, reset = win[1], win[0] + l["window"] - now
            t = math.ceil(reset)
            states.append(f'"{l["name"]}";r={max(l["limit"] - count, 0)};t={t}')
            if count > l["limit"]:
                over = over or l
                retry = max(retry, t)
        ex.add_response_header("RateLimit-Policy", pol)
        ex.add_response_header("RateLimit", ", ".join(states))
        if over:
            ex.add_response_header("Retry-After", str(retry))
            return ex.problem(429, "Too Many Requests", f"{over['name']} limit of {over['limit']} per {over['window']} s reached")
        next()

    return rate_limit
