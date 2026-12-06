"""auth: API keys and JWTs. JWT verification needs the jwt extra (cryptography)."""
import base64
import hmac
import json
import re
import sys
import threading
import time
from urllib.parse import parse_qs

import yaml

from . import duration, read_source, sha256_hex, strict
from ..config import ConfigError

LEEWAY = 60


def build(block, setup):
    strict(block, {"apiKey", "jwt"}, "modules.auth")
    methods, challenge = [], ""
    if "apiKey" in block:
        methods.append(api_key(block["apiKey"], setup))
        challenge = f'ApiKey in="{block["apiKey"]["in"]}", name="{block["apiKey"]["name"]}"'
    if "jwt" in block:
        methods.append(jwt(block["jwt"]))
        challenge = 'Bearer realm="line"'
    if not methods:
        raise ConfigError("modules.auth: at least one of apiKey or jwt is required")

    def auth(ex, next):
        scope_short = False
        for m in methods:
            v = m(ex)
            if v.get("consumer"):
                ex.state["consumer"] = v["consumer"]
                if v.get("plan"):
                    ex.state["plan"] = v["plan"]
                if v.get("limits"):
                    ex.state["plan_limits"] = v["limits"]
                return next()
            scope_short = scope_short or v.get("insufficient_scope", False)
        if scope_short:
            ex.add_response_header("WWW-Authenticate", f'Bearer error="insufficient_scope", scope="{" ".join(block["jwt"]["scopes"])}"')
            return ex.problem(403, "Forbidden", "the token lacks a required scope")
        ex.add_response_header("WWW-Authenticate", challenge)
        ex.problem(401, "Unauthorized", "a valid credential is required")

    return auth


def load_keys(c, metered=False):
    """Read and check a keys document; one at a URL with a pinned key must carry a valid detached signature."""
    raw = read_source(c["keys"])
    if c.get("key"):
        from ..boundary import verify
        verify({"url": c["keys"], "key": c["key"]}, raw)
    doc = yaml.safe_load(raw) or {}
    keys = doc.get("keys") or []
    plans = {}
    for name, p in (doc.get("plans") or {}).items():
        strict(p if p is not None else {}, {"rateLimit", "budget"}, f"keys: plans.{name}")
        p = p or {}
        pid = json.dumps([name, p.get("rateLimit"), p.get("budget")], sort_keys=True, default=str)
        pl = {"plan": name, "id": pid, "rate": None, "budget": None}
        if p.get("rateLimit") is not None:
            r = strict(p["rateLimit"], {"limit", "window"}, f"keys: plans.{name}.rateLimit")
            lim = r.get("limit")
            try:
                w = duration(r.get("window"), "w")
            except ConfigError:
                w = 0
            if not w or isinstance(lim, bool) or not isinstance(lim, int) or lim < 1:
                raise ConfigError(f"keys: plans.{name}.rateLimit: a limit of at least 1 and a window like 60s")
            pl["rate"] = {"name": "plan", "limit": lim, "window": w, "key": "consumer"}
        if p.get("budget") is not None:
            b = strict(p["budget"], {"limit", "window"}, f"keys: plans.{name}.budget")
            lim = b.get("limit")
            try:
                w = duration(b.get("window"), "w")
            except ConfigError:
                w = 0
            if not w or isinstance(lim, bool) or not isinstance(lim, (int, float)) or lim <= 0:
                raise ConfigError(f"keys: plans.{name}.budget: a positive limit and a window like 24h")
            if not metered:
                raise ConfigError(f"keys: plans.{name}.budget: a plan budget is spent at the meter's prices, and this line declares no meter")
            pl["budget"] = {"name": "plan " + pid, "limit": lim, "window": w, "key": "consumer"}
        if pl["rate"] or pl["budget"]:
            plans[name] = pl
    for i, k in enumerate(keys):
        if not isinstance(k, dict) or not k.get("consumer") or bool(k.get("key")) == bool(k.get("sha256")):
            raise ConfigError(f"keys[{i}]: needs a consumer and exactly one of key or sha256")
    return {"keys": keys, "plans": plans}


def api_key(c, setup=None):
    strict(c, {"in", "name", "keys", "key", "refresh"}, "modules.auth.apiKey")
    if c.get("in") not in ("header", "query") or not c.get("name") or not c.get("keys"):
        raise ConfigError("modules.auth.apiKey: needs in (header or query), name and keys")
    every = duration(c.get("refresh") or "60s", "modules.auth.apiKey.refresh")
    if every <= 0:
        raise ConfigError("modules.auth.apiKey.refresh: a duration like 60s")
    metered = "meter" in (((setup or {}).get("config") or {}).get("modules") or {})
    try:
        first = load_keys(c, metered)
    except Exception as e:
        raise ConfigError(f"modules.auth.apiKey.keys: {e}") from e
    current = [first]  # swapped whole: readers see the old list or the new one, never a mix
    if str(c["keys"]).startswith(("http://", "https://")):
        done = (setup or {}).get("done") or threading.Event()

        def refresh():
            while not done.wait(every):
                try:
                    current[0] = load_keys(c, metered)
                except Exception as e:
                    print(f"line: auth: keeping the last good consumer list: {e}", file=sys.stderr, flush=True)

        threading.Thread(target=refresh, daemon=True).start()

    def check(ex):
        if c["in"] == "header":
            presented = ex.header(c["name"])
        else:
            presented = (parse_qs(ex.query).get(c["name"]) or [None])[0]
        if not presented:
            return {}
        digest = sha256_hex(presented)
        lst = current[0]
        for k in lst["keys"]:
            if (k.get("key") and hmac.compare_digest(k["key"], presented)) or \
               (k.get("sha256") and hmac.compare_digest(k["sha256"].lower(), digest)):
                return {"consumer": k["consumer"], "plan": k.get("plan"), "limits": lst["plans"].get(k.get("plan"))}
        return {}

    return check


def b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt(c):
    strict(c, {"issuer", "audience", "scopes"}, "modules.auth.jwt")
    if not c.get("issuer"):
        raise ConfigError("modules.auth.jwt.issuer: required")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    except ImportError as e:
        raise ConfigError("modules.auth.jwt: needs the jwt extra (pip install 'apicommons-line[jwt]')") from e

    issuer = c["issuer"].rstrip("/")
    cache = {"keys": {}, "fetched": 0.0}
    lock = threading.Lock()

    def num(s):
        return int.from_bytes(b64(s), "big")

    def fetch():
        meta = {}
        for path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
            try:
                meta = json.loads(read_source(issuer + path))
            except Exception:
                continue
            if meta.get("jwks_uri"):
                break
        keys = {}
        for k in json.loads(read_source(meta["jwks_uri"])).get("keys", []):
            try:
                if k.get("kty") == "EC" and k.get("crv") == "P-256":
                    keys[k.get("kid")] = ec.EllipticCurvePublicNumbers(num(k["x"]), num(k["y"]), ec.SECP256R1()).public_key()
                elif k.get("kty") == "RSA":
                    keys[k.get("kid")] = rsa.RSAPublicNumbers(num(k["e"]), num(k["n"])).public_key()
            except (KeyError, ValueError):
                continue
        return keys

    def key(kid):
        with lock:
            if kid in cache["keys"] or time.time() - cache["fetched"] < 60:
                return cache["keys"].get(kid)
            cache["fetched"] = time.time()
            try:
                cache["keys"] = fetch()
            except Exception:
                pass
            return cache["keys"].get(kid)

    def check(ex):
        m = re.fullmatch(r"Bearer\s+(\S+)", ex.header("authorization") or "")
        if not m or m[1].count(".") != 2:
            return {}
        head_b, claims_b, sig_b = m[1].split(".")
        try:
            header, claims, sig = json.loads(b64(head_b)), json.loads(b64(claims_b)), b64(sig_b)
        except ValueError:
            return {}
        k = key(header.get("kid"))
        signed = f"{head_b}.{claims_b}".encode()
        try:
            if header.get("alg") == "ES256" and isinstance(k, ec.EllipticCurvePublicKey) and len(sig) == 64:
                der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
                k.verify(der, signed, ec.ECDSA(hashes.SHA256()))
            elif header.get("alg") == "RS256" and isinstance(k, rsa.RSAPublicKey):
                k.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
            else:
                return {}
        except InvalidSignature:
            return {}
        now = time.time()
        if claims.get("iss") != c["issuer"] or not isinstance(claims.get("exp"), (int, float)):
            return {}
        if now > claims["exp"] + LEEWAY:
            return {}
        if isinstance(claims.get("nbf"), (int, float)) and now + LEEWAY < claims["nbf"]:
            return {}
        aud = claims.get("aud")
        if c.get("audience") and not (aud == c["audience"] or (isinstance(aud, list) and c["audience"] in aud)):
            return {}
        granted = set(claims.get("scp") or []) | set(str(claims.get("scope") or "").split())
        if any(s not in granted for s in c.get("scopes") or []):
            return {"insufficient_scope": True}
        return {"consumer": claims.get("sub") or "jwt"}

    return check
