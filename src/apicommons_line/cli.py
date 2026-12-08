"""The line command beyond running: init, check and explain (CLI.md)."""
import json
import os
import re
from urllib.parse import urljoin, urlparse
from pathlib import Path

import yaml

from .config import ConfigError, load
from .modules import MODULES, ORDER, read_source

SETTINGS = "line, name, mode, listen, upstream, health, boundary and modules"


def fix_for(path, msg):
    if path == "line":
        return 'set line: "0.1"'
    if path == "mode":
        return "set mode to reverse (the line stands in front of an API) or forward (it carries your application's calls out)"
    if path == "listen":
        return 'set listen to host:port, for example ":8080"'
    if path == "upstream" and "forward" in msg:
        return "remove upstream: a forward line has none, clients name where they are going"
    if path == "upstream":
        return "set upstream to the http(s) URL of the API this line stands in front of"
    if path == "modules":
        return "remove it, or use a module this build provides: " + ", ".join(sorted(MODULES))
    if path == "modules.routes" and "reverse" in msg:
        return "remove routes, or set mode: reverse"
    if path.startswith("modules."):
        m = path[len("modules."):]
        return f"correct modules.{m} as https://github.com/api-commons/line-spec/blob/main/MODULES.md#{m.lower()} describes it"
    if path == "hub.token" and "never written" not in msg:
        return "set the environment variable or file hub.token names to the line token the hub issued (HUB.md)"
    if path.startswith("boundary"):
        return ("check the boundary URL can be fetched, is signed with the pinned key if one is set, "
                "and that this line declares every module the boundary requires (BOUNDARIES.md)")
    if path:
        return f"remove {path}: a line accepts {SETTINGS}"
    return "fix the YAML or JSON syntax"


def _issue(text):
    text = text.strip()
    if text.startswith("boundary"):
        path, msg = "boundary", text
    elif m := re.match(r"modules\.(\w+)[^:]*: (.*)$", text, re.S):
        path, msg = f"modules.{m[1]}", m[2]
        if k := re.search(r"unknown key (\S+)", msg):
            msg = f"{k[1]} is not a {m[1]} setting"
    elif m := re.match(r"(\w+)\.\S*: (.*)$", text, re.S) if text.split(".", 1)[0] in ORDER else None:
        path, msg = f"modules.{m[1]}", m[2]
    elif m := re.match(r"(\w+): unknown key$", text):
        path, msg = m[1], f"{m[1]} is not a Line setting"
    elif m := re.match(r"([\w.]+): (.*)$", text, re.S):
        path, msg = m[1], m[2]
    else:
        path, msg = "", text
    return {"path": path, "message": msg, "fix": fix_for(path, msg)}


def issues_of(err):
    parts = err.parts if isinstance(err, ConfigError) else [str(err)]
    return [_issue(p) for p in parts if p.strip()]


def check(path):
    """Everything a line does before it listens. [] means it would start."""
    try:
        config = load(path)
    except ConfigError as e:
        return issues_of(e)
    except Exception as e:
        return [{"path": "", "message": str(e), "fix": fix_for("", "")}]
    if config.get("hub"):
        from .hub import start as start_hub
        try:
            start_hub(config["hub"])  # what would refuse the start, check reports
        except ConfigError as e:
            return issues_of(e)
    try:
        if config.get("boundary"):
            from .boundary import fetch_chain, _build
            chain, _ = fetch_chain(config["boundary"])
            _, options = _build(config, chain)
        else:
            from .proxy import build
            _, options = build(config, config.get("modules") or {})
        options["done"].set()
    except Exception as e:
        return issues_of(e)
    return []


DOES = {
    "telemetry": "Sends a trace, a log record and a duration metric for every request to the OpenTelemetry collector, continuing the caller's trace.",
    "cors": "Answers browsers' cross-origin preflights and allows only the origins listed.",
    "auth": "Lets through only requests with a valid API key or JWT, and records who the consumer is.",
    "rateLimit": "Counts requests in fixed windows, tells callers their limit in RateLimit headers, and refuses with 429 once it is reached.",
    "routes": "Decides where each request goes: by path prefix, or only to the operations an OpenAPI defines (404 or 405 otherwise).",
    "meter": "Records the economics of the traffic: calls, bytes, AI tokens and cost, by operation and consumer.",
    "timeouts": "Bounds how long the line waits to connect to the upstream and for its answer (504 when it is too slow).",
}


def explain(config):
    e = {"mode": config["mode"]}
    if config.get("upstream"):
        e["upstream"] = config["upstream"]
    e["boundary"] = (config.get("boundary") or {}).get("url")
    mods = config.get("modules") or {}
    e["modules"] = [{"module": n, "does": DOES[n]} for n in ORDER if n in mods]
    return e


def explain_text(e):
    out = []
    if e["mode"] == "forward":
        out.append("A forward line: it carries your application's calls out to the APIs it names.")
    else:
        out.append(f"A reverse line in front of {e.get('upstream')}.")
    if e["boundary"]:
        out.append(f"It enforces the boundary at {e['boundary']} underneath its own settings.")
    if not e["modules"]:
        out.append("No modules: it forwards requests as they are and does nothing else.")
    for i, m in enumerate(e["modules"], 1):
        out.append(f"{i}. {m['module']}: {m['does']}")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ init

PLAIN = re.compile(r"^[A-Za-z0-9:/._~%?=&+-]+$")


def q(s):
    return s if PLAIN.match(s) else json.dumps(s)


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")


def abs_http(s):
    u = urlparse(s or "")
    return u.scheme in ("http", "https") and bool(u.netloc)


def source(frm):
    if urlparse(frm).scheme in ("http", "https", "file"):
        return read_source(frm), frm
    p = Path(frm).resolve()
    return p.read_bytes(), p.as_uri()


def _meter(w, forward, direction=""):
    if direction == "consumed":
        w("  # The economics of what your application consumes from this provider: calls, bytes,")
        w("  # AI tokens and cost, by operation and model. Point your SDK's base URL at this line.")
        w("  # Usage is served at /_line/usage, to this machine only.")
        w("  meter:")
        w("    direction: consumed")
        w("    expose: /_line/usage")
    elif forward:
        w("  # The economics of what your application consumes: calls, bytes, AI tokens and cost,")
        w("  # by the provider called. Usage is served at /_line/usage, to this machine only.")
    else:
        w("  # The economics of this API: calls, bytes, AI tokens and cost, by operation and")
        w("  # consumer. Usage is served at /_line/usage, to this machine only.")
    if direction != "consumed":
        w("  meter:")
        w("    expose: /_line/usage")
    w("    # Add prices to see cost (the first matching rule applies; errors are never priced):")
    w("    # prices:")
    if forward:
        w("    #   - host: api.openai.com")
        w("    #     inputTokens: 2.50     # per million")
        w("    #     outputTokens: 10.00   # per million")
    else:
        w("    #   - operation: createOrder")
        w("    #     call: 0.01")
        w("    #   - call: 0.001")
    w("    # Or price AI calls from the provider's published plans, matched by model (APIs.io")
    w("    # publishes them for each provider, with the page and date every price was read from):")
    w("    # plans:")
    w("    #   url: https://raw.githubusercontent.com/api-evangelist/openai/main/plans/openai-plans-pricing.yml")
    w("    # Cap spend per window; once it is used up, requests get 429 until the window ends:")
    w("    # budget: { limit: 50, window: 24h }")


def init(frm="", out="line.yaml", mode="reverse", upstream="", force=False, direction=""):
    if direction and direction not in ("produced", "consumed"):
        raise ValueError(f"--direction: {direction!r} must be produced or consumed")
    """Write a commented configuration that starts as it is. Returns {written, modules, next}."""
    out = out or "line.yaml"
    if os.path.exists(out) and not force:
        raise ValueError(f"{out} already exists; pass --force to replace it")
    lines = []
    w = lines.append
    res = {"written": "", "modules": [], "next": []}
    w("# A line: Line 0.1, a composable edge (https://github.com/api-commons/line-spec).")
    w(f"# Written by `line init` from {frm or 'nothing'}. Every setting says what it does; read it back")
    w("# with `line explain`, test it with `line check`, and run it with `line <this file>`.")
    w('line: "0.1"')

    if mode == "forward":
        w("# A name for this line, reported in its telemetry and usage.")
        w("name: outbound")
        w("# forward: your application sends its API calls through this line (set it as the HTTP")
        w("# proxy, e.g. HTTPS_PROXY=http://127.0.0.1:3128), and the line carries them out.")
        w("# HTTPS calls pass as tunnels the line cannot read: it counts calls and bytes per host,")
        w("# not tokens. For the full economics of one provider (an AI model API, say), run")
        w("# `line init --from https://api.provider.com` and point your SDK's base URL at that line.")
        w("mode: forward")
        w("# Where the line listens.")
        w('listen: ":3128"')
        w("modules:")
        _meter(w, True)
        res["modules"] = ["meter"]
        res["next"] = [f"line check {out}", f"line {out}", "HTTPS_PROXY=http://127.0.0.1:3128 <your application>",
                       "curl http://127.0.0.1:3128/_line/usage"]
        return _finish(out, lines, res)

    doc, src = {}, ""
    if frm:
        try:
            raw, src = source(frm)
            doc = yaml.safe_load(raw)
            if not isinstance(doc, dict):
                doc = {}
        except Exception as e:
            if not abs_http(frm):
                raise ValueError(f"--from: {e}") from e
            doc, src = {}, frm
    name, spec, schemes = "", "", {}
    if doc.get("openapi"):
        spec, name = src, (doc.get("info") or {}).get("title", "")
        if not upstream and doc.get("servers"):
            upstream = (doc["servers"][0] or {}).get("url", "")
        schemes = ((doc.get("components") or {}).get("securitySchemes")) or {}
    elif doc.get("apis"):
        a = doc["apis"][0] or {}
        name = a.get("name", "")
        upstream = upstream or a.get("baseURL", "")
        for p in a.get("properties") or []:
            if str(p.get("type", "")).lower() == "openapi" and p.get("url"):
                spec = urljoin(src, p["url"])
                try:
                    od = yaml.safe_load(read_source(spec)) or {}
                    schemes = ((od.get("components") or {}).get("securitySchemes")) or {}
                except Exception:
                    pass
                break
    elif not upstream and abs_http(frm):
        upstream = frm
    if upstream and not abs_http(upstream) and abs_http(src):
        upstream = urljoin(src, upstream)
    if not abs_http(upstream):
        raise ValueError("no upstream: --from names no absolute http(s) server; pass --upstream <url>")
    name = slug(name) or "edge"
    w("# A name for this line, reported in its telemetry and usage.")
    w(f"name: {q(name)}")
    w("# reverse: this line stands in front of an API and forwards requests to it.")
    w("mode: reverse")
    w("# Where the line listens.")
    w('listen: ":8080"')
    w("# The API behind the line.")
    w(f"upstream: {q(upstream)}")
    w("modules:")
    if spec:
        w("  # Only the operations this OpenAPI defines pass; any other path is a 404, any other")
        w("  # method a 405. The meter names each call by its operationId.")
        w("  routes:")
        w(f"    openapi: {q(spec)}")
        res["modules"].append("routes")
    _meter(w, False, direction)
    res["modules"].append("meter")
    for n in sorted(schemes):
        s = schemes[n] or {}
        t = s.get("type")
        if t == "apiKey" and s.get("in") in ("header", "query"):
            w(f"  # The API asks for an API key ({s['in']} {s.get('name')}). To require one at the line, uncomment this and")
            w('  # point keys at a JSON file: {"keys": [{"consumer": "acme", "key": "..."}]}.')
            w("  # auth:")
            w(f"  #   apiKey: {{ in: {s['in']}, name: {s.get('name')}, keys: file:./keys.json }}")
        elif t in ("oauth2", "openIdConnect") or (t == "http" and str(s.get("scheme", "")).lower() == "bearer"):
            w("  # The API asks for bearer tokens. To check JWTs at the line, uncomment this and")
            w("  # name your identity provider:")
            w("  # auth:")
            w(f"  #   jwt: {{ issuer: https://id.example.com, audience: {q(name)} }}")
    res["next"] = [f"line check {out}", f"line explain {out}", f"line {out}", "curl http://127.0.0.1:8080/_line/usage"]
    return _finish(out, lines, res)


def _finish(out, lines, res):
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    res["written"] = os.path.abspath(out)
    return res
