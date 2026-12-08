"""The hub declaration (HUB.md): where many lines are seen together.

`hub` expands into ordinary module settings, filling in only what the
configuration left absent, and never declares auth. The token is read when the
line starts, not when the configuration loads, so `line check` and `line build`
never need the secret. Every request under the hub's URL carries it; no other
request does.
"""
import os
import threading
from urllib.parse import urlparse

_lock = threading.Lock()
_base, _token = "", ""


def base(h):
    return str(h.get("url", "")).rstrip("/")


def validate(h):
    """The reasons a hub declaration cannot be honored, as "path: message" strings."""
    if not isinstance(h, dict):
        return ["hub: must be {url, token, key}"]
    errs = [f"hub.{k}: unknown key" for k in h if k not in ("url", "token", "key")]
    u = urlparse(str(h.get("url", "")))
    if not isinstance(h.get("url"), str) or u.scheme not in ("http", "https") or not u.netloc:
        errs.append(f"hub.url: {h.get('url')!r} is not an http(s) URL")
    tok = h.get("token")
    if not isinstance(tok, str) or not tok.startswith(("env:", "file:")) or len(tok) <= 5 \
            or (tok.startswith("env:") and len(tok) <= 4):
        errs.append("hub.token: env:NAME or file:PATH; a hub token is never written into a configuration")
    if "key" in h and not (isinstance(h["key"], str) and h["key"].startswith("file:")):
        errs.append("hub.key: a file: URL")
    return errs


def expand(c):
    """Fill in what the hub turns on, only where the configuration left it absent."""
    h = c["hub"]
    b = base(h)
    mods = c.get("modules")
    if mods is None:
        mods = c["modules"] = {}
    tel = mods.get("telemetry")
    if tel is None:
        mods["telemetry"] = {"otlp": b}
    elif isinstance(tel, dict) and "otlp" not in tel:
        tel["otlp"] = b
    if "meter" not in mods:
        mods["meter"] = {}
    auth = mods.get("auth")
    ak = auth.get("apiKey") if isinstance(auth, dict) else None
    if isinstance(ak, dict) and "keys" not in ak:
        ak["keys"] = b + "/line/v1/consumers"
        if "key" not in ak:
            ak["key"] = h.get("key") or b + "/line/v1/key.jwk"


def start(h):
    """Read the token. An empty or unreadable token is a refusal to start."""
    from .config import ConfigError
    global _base, _token
    ref = h["token"]
    if ref.startswith("env:"):
        tok = os.environ.get(ref[4:], "")
    else:
        p = ref[5:]
        u = urlparse(ref)
        if p.startswith("//") and u.path:
            p = u.path
        try:
            with open(p, encoding="utf-8") as f:
                tok = f.read()
        except OSError as e:
            raise ConfigError(f"hub.token: {e}") from e
    tok = tok.strip()
    if not tok:
        raise ConfigError(f"hub.token: {ref} is empty")
    with _lock:
        _base, _token = base(h), tok


def authorize(url, headers):
    """Add the hub token to headers for a request bound for the hub, and to nothing else."""
    with _lock:
        b, tok = _base, _token
    if tok and (url == b or url.startswith(b + "/")):
        headers["Authorization"] = "Bearer " + tok
    return headers
