"""The module registry and the helpers modules share.

Each module is its own Python module, imported only when a configuration
declares it.
"""
import hashlib
import importlib
import re
import urllib.request
from urllib.parse import urlparse
from urllib.request import url2pathname

#: The order modules apply in, outermost first (MODULES.md).
ORDER = ["telemetry", "cors", "auth", "rateLimit", "routes", "meter", "timeouts"]

#: Modules this install provides, by their name in line.schema.json.
MODULES = {
    "timeouts": "apicommons_line.modules.timeouts",
    "cors": "apicommons_line.modules.cors",
    "auth": "apicommons_line.modules.auth",
    "rateLimit": "apicommons_line.modules.ratelimit",
    "routes": "apicommons_line.modules.routes",
    "telemetry": "apicommons_line.modules.telemetry",
    "meter": "apicommons_line.modules.meter",
}


def register(name, import_path):
    """Add a module from another package: register("cache", "mypkg.cache")."""
    MODULES[name] = import_path


def factory(name):
    return importlib.import_module(MODULES[name]).build


def strict(block, allowed, where):
    """Refuse keys a module does not define. A line never ignores a setting."""
    from ..config import ConfigError
    if not isinstance(block, dict):
        raise ConfigError(f"{where}: must be a mapping")
    extra = sorted(k for k in block if k not in allowed)
    if extra:
        raise ConfigError(f"{where}: unknown key {', '.join(extra)}")
    return block


def duration(value, where):
    """A Line duration (250ms, 30s, 5m, 1h) in seconds."""
    from ..config import ConfigError
    if value is None:
        return 0
    m = re.fullmatch(r"(\d+)(ms|s|m|h)", str(value))
    if not m:
        raise ConfigError(f"{where}: {value!r} is not a duration")
    return int(m[1]) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[m[2]]


def read_source(uri):
    """Read a file: or http(s): URL named in a configuration."""
    u = urlparse(uri)
    if u.scheme == "file":
        with open(url2pathname(u.path), "rb") as f:
            return f.read()
    if u.scheme in ("http", "https"):
        from ..hub import authorize
        req = urllib.request.Request(uri, headers=authorize(uri, {}))
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.read()
    raise ValueError(f"{uri}: unsupported scheme")


def sha256_hex(s):
    return hashlib.sha256(s.encode()).hexdigest()
