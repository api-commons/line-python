"""meter: the economics of the traffic crossing a line (MODULES.md#meter).

Calls, bytes, AI tokens and cost, by operation and consumer. In reverse mode
the line meters value produced; in forward mode, value consumed.
"""
import json
import re
import threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import strict
from ..config import ConfigError

FIELDS = ("calls", "errors", "bytesIn", "bytesOut", "inputTokens", "outputTokens", "cost")
PRICE_KEYS = {"operation", "host", "method", "call", "megabyte", "inputTokens", "outputTokens"}
MAX_JSON = 4 << 20  # JSON bodies above this are counted, not parsed


class Recorder:
    """Sees the response as it passes, untouched: counts it, and keeps what token usage needs."""

    def __init__(self):
        self.status, self.n, self.kind = 200, 0, ""
        self.body, self.line, self.last_usage = bytearray(), b"", b""

    def start(self, status, content_type):
        self.status = status
        if content_type.startswith("application/json"):
            self.kind = "json"
        elif content_type.startswith("text/event-stream"):
            self.kind = "stream"

    def chunk(self, data):
        self.n += len(data)
        if self.kind == "json":
            if len(self.body) + len(data) <= MAX_JSON:
                self.body += data
            else:
                self.kind = ""
        elif self.kind == "stream":
            self.line += data
            while b"\n" in self.line:
                l, self.line = self.line.split(b"\n", 1)
                l = l.strip()
                if l.startswith(b"data:") and b'"usage"' in l:
                    self.last_usage = l[5:].strip()

    def tokens(self):
        raw = bytes(self.body) if self.kind == "json" else self.last_usage if self.kind == "stream" else b""
        if not raw:
            return 0, 0
        try:
            u = json.loads(raw).get("usage") or {}
        except (ValueError, AttributeError):
            return 0, 0
        n = lambda k: u.get(k) if isinstance(u.get(k), int) else 0
        return n("prompt_tokens") + n("input_tokens"), n("completion_tokens") + n("output_tokens")


def build(block, setup):
    block = strict(block if block is not None else {}, {"currency", "expose", "prices"}, "modules.meter")
    currency = block.get("currency", "USD")
    if not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
        raise ConfigError(f"modules.meter: currency: {currency!r} is not a three-letter currency code")
    prices = block.get("prices") or []
    if not isinstance(prices, list):
        raise ConfigError("modules.meter: prices: must be a list")
    for i, p in enumerate(prices):
        strict(p, PRICE_KEYS, f"modules.meter.prices[{i}]")
        for k in ("call", "megabyte", "inputTokens", "outputTokens"):
            v = p.get(k)
            if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0):
                raise ConfigError(f"modules.meter: prices[{i}]: prices cannot be negative")
    expose = block.get("expose")
    if expose is not None and (not isinstance(expose, str) or not expose.startswith("/")):
        raise ConfigError("modules.meter: expose: must be a path starting with /")

    config = setup["config"]
    direction = "consumed" if config["mode"] == "forward" else "produced"
    name = config.get("name") or "line"
    since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lock = threading.Lock()
    usage = {}

    if expose:
        def report(ex):
            with lock:
                ops = [dict(u) for u in usage.values()]
            total = {k: 0 for k in FIELDS}
            for o in ops:
                for k in FIELDS:
                    total[k] += o[k]
                o["cost"] = round(o["cost"], 6)
            total["cost"] = round(total["cost"], 6)
            ops.sort(key=lambda o: (-o["cost"], -o["calls"], o["operation"] + o["consumer"]))
            body = json.dumps({"line": name, "direction": direction, "currency": currency, "since": since,
                               "totals": total, "operations": ops}).encode()
            ex.respond(200, [("Content-Type", "application/json")], body)
        setup["endpoints"][expose] = report

    def meter(ex, next):
        rec = Recorder()
        ex.observers.append(rec)
        try:
            next()
        finally:
            ex.observers.remove(rec)
        if ex.status is None:
            return
        rec.status = ex.status
        host = urlsplit(ex.target).hostname or (ex.header("host") or "").rsplit(":", 1)[0]
        op = ex.state.get("operation")
        if not op:
            if direction == "consumed":
                op = f"{ex.method} {host}"
            else:
                op = f"{ex.method} /{ex.path.lstrip('/').split('/', 1)[0]}"
        consumer = ex.state.get("consumer") or "anonymous"
        n = {k: 0 for k in FIELDS}
        n["calls"], n["bytesIn"], n["bytesOut"] = 1, len(ex._body or b""), rec.n
        n["inputTokens"], n["outputTokens"] = rec.tokens()
        if rec.status >= 400:
            n["errors"] = 1
        else:
            for p in prices:
                if ((not p.get("operation") or p["operation"] == op)
                        and (not p.get("host") or p["host"].lower() == host.lower())
                        and (not p.get("method") or p["method"].upper() == ex.method.upper())):
                    f = lambda k: p.get(k) or 0
                    n["cost"] = (f("call") + f("megabyte") * (n["bytesIn"] + n["bytesOut"]) / 1e6
                                 + f("inputTokens") * n["inputTokens"] / 1e6 + f("outputTokens") * n["outputTokens"] / 1e6)
                    break
        with lock:
            u = usage.setdefault((op, consumer), {"operation": op, "consumer": consumer, **{k: 0 for k in FIELDS}})
            for k in FIELDS:
                u[k] += n[k]

    return meter
