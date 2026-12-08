"""Reading a line's configuration, and refusing anything it cannot honor."""
import re
from urllib.parse import urlparse

import yaml

from .modules import MODULES

SPEC_VERSION = "0.1"
KEYS = {"line", "name", "mode", "listen", "upstream", "health", "boundary", "hub", "modules"}


class ConfigError(Exception):
    """A configuration this line cannot honor exactly. The line refuses to start.

    `parts` carries each reason separately, so no reason is split or merged by its text."""

    def __init__(self, message, parts=None):
        super().__init__(message)
        self.parts = list(parts) if parts else [message]


def load(path):
    with open(path, encoding="utf-8") as f:
        config = yaml.safe_load(f)
    validate(config)
    return config


def validate(c):
    if not isinstance(c, dict):
        raise ConfigError("config: must be a mapping")
    if "hub" in c:
        from . import hub
        herrs = hub.validate(c["hub"])
        if herrs:
            raise ConfigError("; ".join(herrs), herrs)
        if not isinstance(c.get("modules"), (dict, type(None))):
            raise ConfigError("modules: must be a mapping")
        hub.expand(c)  # before the module check: what hub declares is declared
    errs = [f"{k}: unknown key" for k in c if k not in KEYS]
    if c.get("line") != SPEC_VERSION:
        errs.append(f"line: {c.get('line')!r} is not a supported version (this install speaks {SPEC_VERSION})")
    if "health" in c and not (isinstance(c["health"], str) and c["health"].startswith("/")):
        errs.append(f"health: {c['health']!r} must be a path starting with /")
    mode = c.get("mode")
    if mode == "reverse":
        u = urlparse(str(c.get("upstream", "")))
        if "upstream" not in c:
            errs.append("upstream: required in reverse mode")
        elif u.scheme not in ("http", "https") or not u.netloc:
            errs.append(f"upstream: {c['upstream']!r} is not an http(s) URL")
    elif mode == "forward":
        if "upstream" in c:
            errs.append("upstream: not allowed in forward mode")
        if "routes" in (c.get("modules") or {}):
            errs.append("modules.routes: reverse mode only")
    else:
        errs.append(f"mode: {mode!r} must be reverse or forward")
    if not isinstance(c.get("listen"), str) or not re.fullmatch(r"([^:]*):([0-9]{1,5})", c["listen"]):
        errs.append(f"listen: {c.get('listen')!r} must be host:port")
    if "boundary" in c:
        b = c["boundary"]
        if not isinstance(b, dict) or not isinstance(b.get("url"), str) or set(b) - {"url", "key"}:
            errs.append("boundary: must be {url, key}")
    modules = c.get("modules")
    if modules is not None and not isinstance(modules, dict):
        errs.append("modules: must be a mapping")
    else:
        missing = sorted(m for m in (modules or {}) if m not in MODULES)
        if missing:
            errs.append("modules: not provided by this install: " + ", ".join(missing))
    if errs:
        raise ConfigError("; ".join(errs), errs)
