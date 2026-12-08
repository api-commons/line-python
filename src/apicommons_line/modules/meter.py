"""meter: the economics of the traffic crossing a line (MODULES.md#meter).

Calls, bytes, AI tokens and cost, by operation and consumer. In reverse mode
the line meters value produced; in forward mode, value consumed.
"""
import json
import re
import threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

import math
import time

import yaml

from . import strict, duration, read_source
from ..config import ConfigError
from ..shared import window_start

FIELDS = ("calls", "errors", "bytesIn", "bytesOut", "inputTokens", "outputTokens", "cost")
PRICE_KEYS = {"operation", "host", "method", "plan", "call", "megabyte", "inputTokens", "outputTokens"}
MAX_JSON = 4 << 20  # JSON bodies above this are counted, not parsed


class Recorder:
    """Sees the response as it passes, untouched: counts it, and keeps what token usage needs."""

    def __init__(self):
        self.status, self.n, self.kind = 200, 0, ""
        self.body, self.line, self.last_usage, self.model = bytearray(), b"", b"", ""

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
                if not self.model and l.startswith(b"data:"):
                    m = MODEL.search(l)
                    if m:
                        self.model = m[1].decode("utf-8", "replace")
                if l.startswith(b"data:") and b'"usage"' in l:
                    self.last_usage = l[5:].strip()

    def tokens(self):
        """Input tokens, output tokens and model, as OpenAI or Anthropic report them."""
        raw = bytes(self.body) if self.kind == "json" else self.last_usage if self.kind == "stream" else b""
        if not raw:
            return 0, 0, self.model
        try:
            d = json.loads(raw)
            u = d.get("usage") or {}
        except (ValueError, AttributeError):
            return 0, 0, self.model
        n = lambda k: u.get(k) if isinstance(u.get(k), int) else 0
        model = d.get("model") if isinstance(d.get("model"), str) else self.model
        return n("prompt_tokens") + n("input_tokens"), n("completion_tokens") + n("output_tokens"), model


MODEL = re.compile(rb'"model"\s*:\s*"([^"]+)"')


def slug_of(s):
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")


def parse_budget(name, b, where):
    """A budget block (line.schema.json#/$defs/budget)."""
    strict(b, {"limit", "window", "key"}, where)
    w = duration(b.get("window"), f"{where}.window")
    lim = b.get("limit")
    if not w or isinstance(lim, bool) or not isinstance(lim, (int, float)) or lim <= 0:
        raise ConfigError(f"{where}: a positive limit and a window are required")
    key = b.get("key", "global")
    if key not in ("global", "consumer"):
        raise ConfigError(f"{where}.key: {key!r} must be global or consumer")
    return {"name": name, "limit": lim, "window": w, "key": key}


def load_plans(ref):
    """Per-unit prices from an API Commons Plans document, and its modified date."""
    doc = yaml.safe_load(read_source(ref["url"]))
    if not isinstance(doc, dict) or not doc.get("plans"):
        raise ValueError("no plans")

    def num(v, d):
        try:
            return float(v) if v is not None else d
        except (TypeError, ValueError):
            return d
    plans = []
    for p in doc["plans"]:
        if ref.get("plan") and p.get("id") != ref["plan"] and p.get("name") != ref["plan"]:
            continue
        pl = {"slug": slug_of(p.get("name") or ""), "input": 0.0, "output": 0.0, "per_call": 0.0}
        for e in p.get("entries") or []:
            if e.get("type") and e["type"] != "metered":
                continue
            per = num(e.get("price"), 0) / num(e.get("unit"), 1)
            m = str(e.get("metric") or "").lower()
            if m == "tokens" and e.get("name") == "input":
                pl["input"] = per
            elif m == "tokens" and e.get("name") == "output":
                pl["output"] = per
            elif m in ("requests", "calls"):
                pl["per_call"] = per
        plans.append(pl)
    if not plans:
        raise ValueError(f"no plan {ref.get('plan')!r}")
    mod = doc.get("modified")
    return plans, "" if mod is None else str(mod)


def plan_for(plans, fixed, model):
    if fixed:
        return plans[0]
    m = slug_of(model)
    best = None
    for p in plans:
        if p["slug"] and (m == p["slug"] or m.startswith(p["slug"] + "-")) and (best is None or len(p["slug"]) > len(best["slug"])):
            best = p
    return best


def build(block, setup):
    block = strict(block if block is not None else {}, {"currency", "direction", "expose", "prices", "plans", "budget"}, "modules.meter")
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

    plans = pricing = None
    plans_ref = block.get("plans")
    if plans_ref is not None:
        strict(plans_ref, {"url", "plan"}, "modules.meter.plans")
        try:
            plans, mod = load_plans(plans_ref)
        except Exception as e:
            raise ConfigError(f"modules.meter: plans: {plans_ref.get('url')}: {e}")
        pricing = {"source": plans_ref["url"], "modified": mod}
    budgets = []
    if block.get("budget") is not None:
        budgets.append(parse_budget("default", block["budget"], "modules.meter.budget"))
    budgets += (setup.get("boundary") or {}).get("budgets") or []
    base_budgets = budgets
    spent = {}  # budget name + key -> [window start, cost, window length]
    swept = [-math.inf]

    config = setup["config"]
    direction = "consumed" if config["mode"] == "forward" else "produced"
    if "direction" in block:
        if block["direction"] not in ("produced", "consumed"):
            raise ConfigError(f"modules.meter: direction: {block['direction']!r} must be produced or consumed")
        direction = block["direction"]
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
            doc = {"line": name, "direction": direction, "currency": currency, "since": since,
                   "totals": total, "operations": ops}
            if pricing:
                doc["pricing"] = pricing
            body = json.dumps(doc).encode()
            ex.respond(200, [("Content-Type", "application/json")], body)
        setup["endpoints"][expose] = report

    started = time.time_ns()

    def metrics():
        sv = lambda k, v: {"key": k, "value": {"stringValue": v}}
        now, t0 = str(time.time_ns()), str(started)
        series = {}

        def point(name, u, extra, v, dbl=False):
            attrs = [sv("line.meter.operation", u["operation"]), sv("line.meter.consumer", u["consumer"]),
                     sv("line.meter.direction", direction), sv("line.meter.currency", currency)]
            if u.get("model"):
                attrs.append(sv("line.meter.model", u["model"]))
            if u.get("plan"):
                attrs.append(sv("line.meter.plan", u["plan"]))
            p = {"attributes": attrs + extra, "startTimeUnixNano": t0, "timeUnixNano": now}
            if dbl:
                p["asDouble"] = round(v, 6)
            else:
                p["asInt"] = str(v)
            series.setdefault(name, []).append(p)
        with lock:
            for u in usage.values():
                point("line.meter.calls", u, [], u["calls"])
                point("line.meter.errors", u, [], u["errors"])
                point("line.meter.bytes", u, [sv("line.meter.flow", "in")], u["bytesIn"])
                point("line.meter.bytes", u, [sv("line.meter.flow", "out")], u["bytesOut"])
                point("line.meter.tokens", u, [sv("line.meter.flow", "input")], u["inputTokens"])
                point("line.meter.tokens", u, [sv("line.meter.flow", "output")], u["outputTokens"])
                point("line.meter.cost", u, [], u["cost"], True)
        units = {"line.meter.calls": "{call}", "line.meter.errors": "{call}", "line.meter.bytes": "By",
                 "line.meter.tokens": "{token}", "line.meter.cost": currency}
        return [{"name": n, "unit": units[n], "sum": {"aggregationTemporality": 2, "isMonotonic": True, "dataPoints": series[n]}}
                for n in units if n in series]
    setup.setdefault("metrics", []).append(metrics)

    def meter(ex, next):
        who = ex.state.get("consumer") or ""
        budgets = base_budgets
        p = ex.state.get("plan_limits")
        if p and p.get("budget"):
            budgets = base_budgets + [p["budget"]]
        bkey = lambda b: f"{b['name']}|{who or 'ip:' + ex.client_ip}" if b["key"] == "consumer" else b["name"]
        def shared_id(b):
            if b["key"] == "consumer":
                return f"budget/{b['name']}/consumer:{who}" if who else f"budget/{b['name']}/ip:{ex.client_ip}"
            return f"budget/{b['name']}/global"
        if budgets:
            now = time.monotonic()
            retry = 0
            for b in budgets:
                if b.get("shared"):
                    wall = time.time()
                    start = window_start(wall, b["window"])
                    if b["shared"].known(shared_id(b), b["window"], start) >= b["limit"] - 1e-9:
                        retry = max(retry, math.ceil(start + b["window"] - wall))
            with lock:
                for b in budgets:
                    if b.get("shared"):
                        continue
                    sp = spent.get(bkey(b))
                    if sp and now - sp[0] < b["window"] and sp[1] >= b["limit"] - 1e-9:
                        retry = max(retry, math.ceil(sp[0] + b["window"] - now))
            if retry > 0:
                ex.add_response_header("Retry-After", str(retry))
                return ex.problem(429, "Budget Exhausted", "the spend budget for this window is used up")
        rec = Recorder()
        mcp_op = mcp_tool(ex) if not ex.state.get("operation") else ""
        ex.observers.append(rec)
        try:
            next()
        finally:
            ex.observers.remove(rec)
        if ex.status is None:
            return
        rec.status = ex.status
        host = urlsplit(ex.target).hostname or (ex.header("host") or "").rsplit(":", 1)[0]
        op = ex.state.get("operation") or mcp_op
        if not op:
            if direction == "consumed":
                op = f"{ex.method} {host}"
            else:
                op = f"{ex.method} /{ex.path.lstrip('/').split('/', 1)[0]}"
        consumer = who or "anonymous"
        plan = ex.state.get("plan") or ""
        n = {k: 0 for k in FIELDS}
        n["calls"], n["bytesIn"], n["bytesOut"] = 1, len(ex._body or b""), rec.n
        n["inputTokens"], n["outputTokens"], model = rec.tokens()
        model = model or ""
        if rec.status >= 400:
            n["errors"] = 1
        else:
            for p in prices:
                if ((not p.get("operation") or p["operation"] == op)
                        and (not p.get("host") or p["host"].lower() == host.lower())
                        and (not p.get("method") or p["method"].upper() == ex.method.upper())
                        and (not p.get("plan") or p["plan"] == plan)):
                    f = lambda k: p.get(k) or 0
                    n["cost"] = (f("call") + f("megabyte") * (n["bytesIn"] + n["bytesOut"]) / 1e6
                                 + f("inputTokens") * n["inputTokens"] / 1e6 + f("outputTokens") * n["outputTokens"] / 1e6)
                    break
            else:
                if plans:
                    pl = plan_for(plans, bool(plans_ref.get("plan")), model)
                    if pl:
                        n["cost"] = pl["per_call"] + pl["input"] * n["inputTokens"] + pl["output"] * n["outputTokens"]
        now = time.monotonic()
        with lock:
            u = usage.setdefault((op, consumer, model, plan), {"operation": op, "consumer": consumer, **({"model": model} if model else {}),
                                                               **({"plan": plan} if plan else {}),
                                                         **{k: 0 for k in FIELDS}})
            for k in FIELDS:
                u[k] += n[k]
            if now - swept[0] >= 60:  # spend in windows that are over
                for k in [k for k, sp in spent.items() if now - sp[0] >= sp[2]]:
                    del spent[k]
                swept[0] = now
            for b in budgets:
                if b.get("shared"):
                    if n["cost"] > 0:
                        b["shared"].add(shared_id(b), b["window"], window_start(time.time(), b["window"]), n["cost"])
                    continue
                k = bkey(b)
                sp = spent.get(k)
                if not sp or now - sp[0] >= b["window"]:
                    sp = spent[k] = [now, 0.0, b["window"]]
                sp[1] += n["cost"]

    return meter


MCP_MAX = 1 << 20


def mcp_tool(ex):
    """Name an MCP tool call "tools/call <name>" (MODULES.md meter): a POST with a
    JSON body of at most 1 MiB that is one JSON-RPC 2.0 message calling tools/call.
    The body is only read, never changed: the upstream receives it as sent."""
    if ex.method != "POST" or "json" not in (ex.header("content-type") or "").lower():
        return ""
    raw = ex.body()
    if not raw or len(raw) > MCP_MAX:
        return ""
    try:
        msg = json.loads(raw)
    except ValueError:
        return ""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or msg.get("method") != "tools/call":
        return ""
    params = msg.get("params")
    name = params.get("name") if isinstance(params, dict) else None
    return f"tools/call {name}" if isinstance(name, str) and name else ""
