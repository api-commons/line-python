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


def sweep(counter, now):
    """Drop windows that are over, at most once a window, so a line that sees
    many clients or consumers does not keep every one it ever saw. Returns how
    many windows are still open. Callers hold the lock."""
    if now - counter.get("swept", -math.inf) >= counter["window"]:
        windows = counter["windows"]
        for k in [k for k, w in windows.items() if now - w[0] >= counter["window"]]:
            del windows[k]
        counter["swept"] = now
    return len(counter["windows"])


def hit(counter, key, now):
    """Count one request against counter's window for key; returns (count, reset).
    Callers hold the lock."""
    sweep(counter, now)
    win = counter["windows"].get(key)
    if win is None or now - win[0] >= counter["window"]:
        win = counter["windows"][key] = [now, 0]
    win[1] += 1
    return win[1], win[0] + counter["window"] - now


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
        if p and p.get("rates"):
            with lock:
                for pid in list(plans):  # settings replaced by a refresh, once their windows are over
                    if pid != p["id"] and sum(sweep(pc, now) for pc in plans[pid]) == 0:
                        del plans[pid]
                pcs = plans.get(p["id"])
                if pcs is None:
                    pcs = plans[p["id"]] = [{**r, "windows": {}} for r in p["rates"]]
            all = limits + pcs
            pol = ", ".join(x for x in [policy] + [f'"{pc["name"]}";q={pc["limit"]};w={int(pc["window"])}' for pc in pcs] if x)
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
                    count, reset = hit(l, key, now)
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
