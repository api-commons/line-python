"""telemetry: OpenTelemetry traces, logs and metrics over OTLP/HTTP JSON, with W3C Trace Context."""
import bisect
import json
import os
import random
import re
import threading
import time
import urllib.request

from . import strict
from ..config import ConfigError, SPEC_VERSION

# Names this process for as long as it runs (service.instance.id).
INSTANCE_ID = os.urandom(16).hex()

TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})")
BOUNDS = [0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10]
SCOPE = {"name": "line-python", "version": SPEC_VERSION}


def s(key, v):
    return {"key": key, "value": {"stringValue": v}}


def i(key, v):
    return {"key": key, "value": {"intValue": str(v)}}


def build(block, setup):
    strict(block, {"otlp", "signals", "sampleRate"}, "modules.telemetry")
    base = str(block.get("otlp", ""))
    if not re.match(r"https?://", base):
        raise ConfigError("modules.telemetry.otlp: an http(s) URL is required")
    signals = block.get("signals") or ["logs", "metrics", "traces"]
    for sig in signals:
        if sig not in ("logs", "metrics", "traces"):
            raise ConfigError(f"modules.telemetry.signals: {sig!r} is not logs, metrics or traces")
    rate = block.get("sampleRate", 1)
    if not isinstance(rate, (int, float)) or not 0 <= rate <= 1:
        raise ConfigError("modules.telemetry.sampleRate: must be between 0 and 1")
    base = base.rstrip("/")
    setup.setdefault("metrics", [])  # metric objects other modules (meter) contribute
    cfg = setup["config"]
    resource = {"attributes": [s("service.name", cfg.get("name") or "line"), s("service.instance.id", INSTANCE_ID), s("line.mode", cfg["mode"])]}
    if cfg.get("upstream"):
        resource["attributes"].append(s("line.upstream", cfg["upstream"]))
    resource["attributes"].append(s("line.modules", ",".join(setup.get("in_force", []))))
    bases = [base]
    floor = setup.get("boundary")
    if floor:
        bases += [u.rstrip("/") for u in floor["extra_otlp"]]
        resource["attributes"] += [s("line.boundary.id", floor["id"]), s("line.boundary.version", floor["version"])]
    pending, lock = [], threading.Lock()

    def post(path, body):
        # Dropped on failure: telemetry never holds up the line.
        for b in bases:
            try:
                req = urllib.request.Request(b + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=3).close()
            except Exception:
                pass

    def attrs(r):
        return [s("http.request.method", r["method"]), s("url.path", r["path"]), i("http.response.status_code", r["status"]), s("server.address", r["host"])]

    def traces(batch):
        spans = []
        for r in batch:
            if not r["sampled"]:
                continue
            span = {"traceId": r["trace"], "spanId": r["span"], "name": r["method"], "kind": 2,
                    "startTimeUnixNano": str(r["start"]), "endTimeUnixNano": str(r["end"]), "attributes": attrs(r)}
            if r.get("parent"):
                span["parentSpanId"] = r["parent"]
            if r["status"] >= 500:
                span["status"] = {"code": 2}
            spans.append(span)
        return {"resourceSpans": [{"resource": resource, "scopeSpans": [{"scope": SCOPE, "spans": spans}]}]}

    def logs(batch):
        return {"resourceLogs": [{"resource": resource, "scopeLogs": [{"scope": SCOPE, "logRecords": [
            {"timeUnixNano": str(r["end"]), "severityNumber": 9, "severityText": "INFO",
             "body": {"stringValue": f'{r["method"]} {r["path"]} {r["status"]}'},
             "attributes": attrs(r), "traceId": r["trace"], "spanId": r["span"]} for r in batch]}]}]}

    def metrics(batch):
        groups = {}
        for r in batch:
            g = groups.setdefault((r["method"], r["status"]), {"count": 0, "sum": 0.0, "buckets": [0] * (len(BOUNDS) + 1)})
            d = (r["end"] - r["start"]) / 1e9
            g["count"] += 1
            g["sum"] += d
            g["buckets"][bisect.bisect_left(BOUNDS, d)] += 1
        start, end = min(r["start"] for r in batch), max(r["end"] for r in batch)
        points = [{"startTimeUnixNano": str(start), "timeUnixNano": str(end), "count": str(g["count"]), "sum": round(g["sum"], 6),
                   "bucketCounts": [str(n) for n in g["buckets"]], "explicitBounds": BOUNDS,
                   "attributes": [s("http.request.method", m), i("http.response.status_code", st)]} for (m, st), g in groups.items()]
        return {"resourceMetrics": [{"resource": resource, "scopeMetrics": [{"scope": SCOPE, "metrics": [
            {"name": "http.server.request.duration", "unit": "s", "histogram": {"aggregationTemporality": 1, "dataPoints": points}},
            *[m for more in setup.get("metrics", []) for m in more()]]}]}]}

    done = setup.get("done") or threading.Event()

    def loop():
        while True:
            if done.wait(1):
                # Replaced by a refresh: let in-flight requests finish, flush, stop.
                time.sleep(2)
                flush()
                return
            flush()

    def flush():
        with lock:
            batch = pending[:]
            pending.clear()
        if batch:
            if "traces" in signals:
                post("/v1/traces", traces(batch))
            if "logs" in signals:
                post("/v1/logs", logs(batch))
            if "metrics" in signals:
                post("/v1/metrics", metrics(batch))

    threading.Thread(target=loop, daemon=True).start()

    def finish(ex):
        r = ex.state["telemetry"]
        r["status"], r["end"] = ex.status or 0, time.time_ns()
        with lock:
            pending.append(r)

    def telemetry(ex, next):
        r = {"span": os.urandom(8).hex(), "method": ex.method, "path": ex.path, "host": ex.header("host") or "", "start": time.time_ns()}
        m = TRACEPARENT.fullmatch(ex.header("traceparent") or "")
        if m and m[1] != "0" * 32:
            r.update(trace=m[1], parent=m[2], sampled=m[3] == "01")
        else:
            r.update(trace=os.urandom(16).hex(), sampled=random.random() < rate)
        ex.set_header("traceparent", f'00-{r["trace"]}-{r["span"]}-{"01" if r["sampled"] else "00"}')
        ex.state["telemetry"] = r
        ex.state.setdefault("on_finish", []).append(finish)
        next()

    return telemetry
