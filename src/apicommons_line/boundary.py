"""Boundaries: fetch, verify and federate policy floors, and keep them fresh (BOUNDARIES.md)."""
import base64
import json
import sys
import threading
import time

import yaml

from .config import ConfigError
from .modules import ORDER, duration, read_source
from .shared import Shared

DOC_KEYS = {"boundary", "id", "version", "owner", "refresh", "parents", "state", "floor"}
FLOOR_KEYS = {"require", "timeouts", "rateLimit", "cors", "telemetry", "budget"}


def _b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify(ref, raw):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    except ImportError:
        raise ConfigError("boundary key set, but signatures need: pip install 'apicommons-line[jwt]'")
    jwk = json.loads(read_source(ref["key"]))
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ConfigError("key: not an EC P-256 JWK")
    pub = ec.EllipticCurvePublicNumbers(int.from_bytes(_b64(jwk["x"]), "big"), int.from_bytes(_b64(jwk["y"]), "big"),
                                        ec.SECP256R1()).public_key()
    sig = _b64(read_source(ref["url"] + ".sig").decode().strip().rstrip("="))
    if len(sig) != 64:
        raise ConfigError("signature: not a 64-byte ES256 signature")
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, raw, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise ConfigError("signature: does not verify with the pinned key")


def fetch_chain(ref):
    """The boundary and all its ancestors, depth first, plus their raw bytes joined."""
    out, raws = [], []

    def walk(ref, path):
        url = ref.get("url")
        if not isinstance(url, str):
            raise ConfigError("boundary: url required")
        if url in path:
            raise ConfigError(f"boundary {url}: parents loop")
        if len(path) >= 8:
            raise ConfigError(f"boundary {url}: chain deeper than 8")
        try:
            raw = read_source(url)
            if ref.get("key"):
                verify(ref, raw)
            d = yaml.safe_load(raw)
        except ConfigError as e:
            raise ConfigError(f"boundary {url}: {e}")
        except Exception as e:
            raise ConfigError(f"boundary {url}: {e}")
        if not isinstance(d, dict) or set(d) - DOC_KEYS or d.get("boundary") != "0.1" \
                or not d.get("id") or not d.get("version") or not isinstance(d.get("floor"), dict):
            raise ConfigError(f"boundary {url}: not a boundary 0.1 document")
        if "state" in d:
            st = d["state"]
            if not isinstance(st, dict) or set(st) - {"url"} or not isinstance(st.get("url"), str) or not st["url"]:
                raise ConfigError(f"boundary {url}: state: needs a url, and nothing else")
        extra = set(d["floor"]) - FLOOR_KEYS
        if extra:
            raise ConfigError(f"boundary {url}: floor.{sorted(extra)[0]}: not a floor setting")
        for r in d["floor"].get("require") or []:
            if r not in ORDER:
                raise ConfigError(f"boundary {url}: require: {r!r} is not a module")
        out.append(d)
        raws.append(raw)
        for p in d.get("parents") or []:
            if not isinstance(p, dict) or set(p) - {"url", "key"}:
                raise ConfigError(f"boundary {url}: parents: must be {{url, key}}")
            walk(p, path + [url])

    walk(ref, [])
    return out, b"\0".join(raws)


def _inter(a, b):
    if "*" in a:
        return list(b)
    if "*" in b:
        return list(a)
    return [x for x in a if x in b]


def effective(config, chain):
    """A line's modules combined with every floor in the chain."""
    own = config.get("modules") or {}
    mods = {k: (dict(v) if isinstance(v, dict) else v) for k, v in own.items()}
    floor = {"id": chain[0]["id"], "version": chain[0]["version"], "limits": [], "extra_otlp": [], "budgets": [], "shared": []}
    for i, d in enumerate(chain):
        f = d["floor"]
        shared = None
        if d.get("state"):
            shared = Shared(d["state"]["url"], d["id"])
            floor["shared"].append(shared)
        for r in f.get("require") or []:
            if r not in own:
                raise ConfigError(f"boundary {d['id']} requires modules.{r}, which this line does not declare")
        if "timeouts" in f:
            cur = mods.setdefault("timeouts", {})
            for k, v in (f["timeouts"] or {}).items():
                fd = duration(v, f"boundary {d['id']}: timeouts.{k}")
                if k not in cur or fd < duration(cur[k], f"modules.timeouts.{k}"):
                    cur[k] = v
        if "rateLimit" in f:
            l = f["rateLimit"]
            if not isinstance(l, dict) or set(l) - {"limit", "window", "key"} or not isinstance(l.get("limit"), int) \
                    or l["limit"] < 1 or not duration(l.get("window"), f"boundary {d['id']}: rateLimit.window"):
                raise ConfigError(f"boundary {d['id']}: rateLimit: limit and window are required")
            floor["limits"].append({"name": "boundary" if i == 0 else f"boundary-{i + 1}", "limit": l["limit"],
                                    "window": duration(l["window"], ""), "key": l.get("key", "ip"), "shared": shared})
        if "budget" in f:
            from .modules.meter import parse_budget
            b = parse_budget("boundary" if i == 0 else f"boundary-{i + 1}", f["budget"] or {}, f"boundary {d['id']}: budget")
            if "meter" not in own:
                raise ConfigError(f"boundary {d['id']} sets a budget, which needs modules.meter to count spend; declare meter")
            b["shared"] = shared
            floor["budgets"].append(b)
        if "cors" in f:
            fc = dict(f["cors"] or {})
            if "cors" in mods:
                cur = mods["cors"]
                cur["origins"] = _inter(cur.get("origins") or [], fc.get("origins") or [])
                for k in ("methods", "headers"):
                    if cur.get(k) is not None and fc.get(k) is not None:
                        cur[k] = _inter(cur[k], fc[k])
                    elif fc.get(k) is not None:
                        cur[k] = fc[k]
                cur["credentials"] = bool(cur.get("credentials")) and bool(fc.get("credentials"))
                if fc.get("maxAge") is not None and (cur.get("maxAge") is None or
                                                     duration(fc["maxAge"], "") < duration(cur["maxAge"], "")):
                    cur["maxAge"] = fc["maxAge"]
            else:
                mods["cors"] = fc
        if "telemetry" in f:
            ft = dict(f["telemetry"] or {})
            if "telemetry" in mods:
                cur = mods["telemetry"]
                if ft.get("otlp") and ft["otlp"] != cur.get("otlp"):
                    floor["extra_otlp"].append(ft["otlp"])
                if cur.get("signals") is not None:
                    sig = list(cur["signals"])
                    for x in ft.get("signals") or ["logs", "metrics", "traces"]:
                        if x not in sig:
                            sig.append(x)
                    cur["signals"] = sig
                if cur.get("sampleRate") is not None:
                    cur["sampleRate"] = max(cur["sampleRate"], ft.get("sampleRate", 1))
            else:
                mods["telemetry"] = ft
    return mods, floor


def _build(config, chain):
    from .proxy import build
    mods, floor = effective(config, chain)
    return build(config, mods, floor)


def start(config, swap):
    """Fetch, verify and build the chain (raising to refuse start), then refresh it in the background."""
    ref = config["boundary"]
    chain, raw = fetch_chain(ref)
    built = _build(config, chain)
    first = built

    def every(c):
        try:
            return duration(c[0].get("refresh"), "refresh") or 60
        except ConfigError:
            return 60

    def refresh():
        nonlocal chain, raw, built
        while True:
            time.sleep(every(chain))
            try:
                nxt, nraw = fetch_chain(ref)
                if nraw == raw:
                    continue
                nb = _build(config, nxt)
                swap(nb)
                built[1]["done"].set()
                built = nb
                chain, raw = nxt, nraw
                print(f"line: boundary now at version {chain[0]['version']}", file=sys.stderr)
            except Exception as e:
                print(f"line: boundary refresh failed, keeping version {chain[0]['version']}: {e}", file=sys.stderr)

    threading.Thread(target=refresh, daemon=True).start()
    return first
