"""routes: other upstreams by prefix, or only the operations of an OpenAPI."""
import re
from urllib.parse import urlsplit

import yaml

from . import read_source, strict
from ..config import ConfigError

METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace", "query"}


def split(path):
    return path.strip("/").split("/")


def matches(template, path):
    return len(template) == len(path) and all(
        (path[i] != "" if re.fullmatch(r"\{.+\}", t) else t == path[i]) for i, t in enumerate(template))


def build(block, setup):
    strict(block, {"openapi", "overlay", "rules"}, "modules.routes")
    if "overlay" in block:
        raise ConfigError("modules.routes.overlay: not provided by this install")
    rules = []
    for i, r in enumerate(block.get("rules") or []):
        strict(r, {"prefix", "upstream", "stripPrefix"}, f"modules.routes.rules[{i}]")
        u = urlsplit(str(r.get("upstream", "")))
        if u.scheme not in ("http", "https") or not str(r.get("prefix", "")).startswith("/"):
            raise ConfigError(f"modules.routes.rules[{i}]: needs a /prefix and an http(s) upstream")
        rules.append({**r, "base": r["prefix"].rstrip("/")})
    rules.sort(key=lambda r: -len(r["prefix"]))

    if rules:
        def target(path):
            for r in rules:
                if path == r["prefix"] or path.startswith(r["base"] + "/"):
                    return r["upstream"], ("/" + path[len(r["base"]):].lstrip("/")) if r.get("stripPrefix") else path
            return None
        setup["options"]["target"] = target

    if "openapi" not in block:
        return None
    try:
        doc = yaml.safe_load(read_source(block["openapi"]))
    except Exception as e:
        raise ConfigError(f"modules.routes.openapi: {e}") from e
    ops = [(split(p), {m.lower(): ((v or {}).get("operationId") if isinstance(v, dict) else None)
                       for m, v in (item or {}).items() if m.lower() in METHODS})
           for p, item in ((doc or {}).get("paths") or {}).items()]
    if not ops:
        raise ConfigError("modules.routes.openapi: no paths")

    def openapi(ex, next):
        segs = split(ex.path)
        hits = [methods for t, methods in ops if matches(t, segs)]
        for m in hits:
            if ex.method.lower() in m:
                if m[ex.method.lower()]:
                    ex.state["operation"] = m[ex.method.lower()]
                return next()
        if hits:
            return ex.problem(405, "Method Not Allowed", f"{ex.method} is not an operation on {ex.path}")
        ex.problem(404, "Not Found", f"{ex.path} is not in this API")

    return openapi
