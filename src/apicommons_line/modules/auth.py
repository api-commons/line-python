"""auth: API keys and JWTs. JWT verification needs the jwt extra (cryptography)."""
import base64
import hashlib
import hmac
import os
import json
import re
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

import yaml

from . import duration, read_source, sha256_hex, strict
from ..config import ConfigError

LEEWAY = 60


def build(block, setup):
    strict(block, {"apiKey", "jwt", "anonymous", "identity"}, "modules.auth")
    if not any(k in block for k in ("apiKey", "jwt", "anonymous")):
        raise ConfigError("modules.auth: at least one of apiKey, jwt or anonymous is required")
    methods, challenge = [], ""
    plans = lambda name: None  # noqa: E731
    if "apiKey" in block:
        m = api_key(block["apiKey"], setup)
        methods.append(m)
        plans = m.plans
        challenge = f'ApiKey in="{block["apiKey"]["in"]}", name="{block["apiKey"]["name"]}"'
    if "jwt" in block:
        methods.append(jwt(block["jwt"], plans))
        challenge = 'Bearer realm="line"'
    if "anonymous" in block:
        methods.append(anonymous(block["anonymous"], block.get("apiKey"), plans))
    secret = None
    if "identity" in block:
        ident = strict(block["identity"] or {}, {"secret"}, "modules.auth.identity")
        secret = read_secret(ident.get("secret"))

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
                if secret is not None:
                    sign(ex, secret, v["consumer"], v.get("plan") or "")
                return next()
            scope_short = scope_short or v.get("insufficient_scope", False)
        if scope_short:
            ex.add_response_header("WWW-Authenticate", f'Bearer error="insufficient_scope", scope="{" ".join(block["jwt"]["scopes"])}"')
            return ex.problem(403, "Forbidden", "the token lacks a required scope")
        if challenge:
            ex.add_response_header("WWW-Authenticate", challenge)
        ex.problem(401, "Unauthorized", "a valid credential is required")

    return auth


def sign(ex, secret, consumer, plan):
    """Tell the upstream who crossed the line (MODULES.md#auth, identity)."""
    for h in ("Line-Consumer", "Line-Plan", "Line-Identity"):
        del ex.headers[h]
    t = str(int(time.time()))
    mac = hmac.new(secret, f"{t}.{consumer}.{plan}".encode(), hashlib.sha256).hexdigest()
    ex.headers["Line-Consumer"] = consumer
    if plan:
        ex.headers["Line-Plan"] = plan
    ex.headers["Line-Identity"] = f"t={t},v1={mac}"


def read_secret(src):
    src = str(src or "")
    if src.startswith("env:"):
        v = os.environ.get(src[4:], "")
    elif src.startswith("file:"):
        try:
            v = read_source(src).decode().strip()
        except Exception as e:
            raise ConfigError(f"modules.auth.identity.secret: {e}") from e
    else:
        raise ConfigError("modules.auth.identity.secret: env:NAME or a file: URL")
    if not v:
        raise ConfigError(f"modules.auth.identity.secret: {src} is missing or empty")
    return v.encode()


def anonymous(a, key_cfg, plans):
    """Let a request that presents no credential through as one consumer, on the plan its origin picks."""
    a = strict(a or {}, {"consumer", "plan", "origins"}, "modules.auth.anonymous")
    if not a.get("plan"):
        raise ConfigError("modules.auth.anonymous.plan: required")
    consumer = a.get("consumer") or "anonymous"
    matches = []
    for i, o in enumerate(a.get("origins") or []):
        u = urlsplit(str(o.get("origin") or "")) if isinstance(o, dict) else None
        if not u or u.scheme not in ("http", "https") or not u.netloc or u.path not in ("", "/") or not o.get("plan"):
            raise ConfigError(f"modules.auth.anonymous.origins[{i}]: {{origin: an http(s) origin, plan}}")
        host = u.netloc.lower()
        sub = host.startswith("*.")
        matches.append((u.scheme, host[2:] if sub else host, sub, o["plan"]))

    def presented(ex):
        if ex.header("authorization"):
            return True
        if key_cfg:
            if key_cfg.get("in") == "query":
                return bool((parse_qs(ex.query).get(key_cfg["name"]) or [""])[0])
            return bool(ex.header(key_cfg["name"]))
        return False

    def check(ex):
        if presented(ex):
            return {}
        plan = a["plan"]
        u = urlsplit(ex.header("origin") or ex.header("referer") or "")
        host = u.netloc.lower()
        if host:
            for scheme, h, sub, p in matches:
                if u.scheme == scheme and ((not sub and host == h) or (sub and host.endswith("." + h))):
                    plan = p
                    break
        return {"consumer": consumer, "plan": plan, "limits": plans(plan)}

    return check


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
        pl = {"plan": name, "id": pid, "rates": [], "budget": None}
        rates = p.get("rateLimit")
        if rates is not None:
            if not isinstance(rates, list):
                rates = [rates]
            if not rates:
                raise ConfigError(f"keys: plans.{name}.rateLimit: {{limit, window}} or a list of them")
        seen = set()
        for r in rates or []:
            r = strict(r, {"limit", "window"}, f"keys: plans.{name}.rateLimit")
            lim = r.get("limit")
            try:
                w = duration(r.get("window"), "w")
            except ConfigError:
                w = 0
            if not w or isinstance(lim, bool) or not isinstance(lim, int) or lim < 1:
                raise ConfigError(f"keys: plans.{name}.rateLimit: a limit of at least 1 and a window like 60s")
            if w in seen:
                raise ConfigError(f"keys: plans.{name}.rateLimit: two limits with the window {r.get('window')}")
            seen.add(w)
            n = f"plan-{r.get('window')}" if len(rates) > 1 else "plan"
            pl["rates"].append({"name": n, "limit": lim, "window": w, "key": "consumer"})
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
        if pl["rates"] or pl["budget"]:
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

    check.plans = lambda plan: current[0]["plans"].get(plan)
    return check


def b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def strs(v, where):
    """A string or a list of strings."""
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
        return v
    raise ConfigError(f"{where}: a string or a list of strings")


def path_under(path, prefix):
    p = prefix.rstrip("/")
    return p == "" or path == p or path.startswith(p + "/")


def jwt(c, plans=lambda name: None):
    strict(c, {"issuer", "audience", "audiences", "scopes", "plan"}, "modules.auth.jwt")
    if not c.get("issuer"):
        raise ConfigError("modules.auth.jwt.issuer: required")
    line_aud = strs(c.get("audience"), "modules.auth.jwt.audience")
    by_path = []
    for i, a in enumerate(c.get("audiences") or []):
        where = f"modules.auth.jwt.audiences[{i}]"
        a = strict(a, {"prefix", "audience"}, where)
        if not str(a.get("prefix") or "").startswith("/"):
            raise ConfigError(f"{where}.prefix: a path starting with /")
        auds = strs(a.get("audience"), f"{where}.audience")
        if not auds:
            raise ConfigError(f"{where}.audience: a string or a list of strings")
        by_path.append((a["prefix"], auds))
    plan_cfg = c.get("plan")
    if plan_cfg is not None:
        plan_cfg = strict(plan_cfg, {"claim", "scope", "values", "otherwise"}, "modules.auth.jwt.plan")
        if not plan_cfg.get("claim"):
            raise ConfigError("modules.auth.jwt.plan.claim: required")

    def audiences_for(path):
        """The longest matching audiences prefix's, else the line-wide ones.

        None means none are configured (no check); a matching prefix whose
        audiences all drop out lets no token through."""
        best = None
        for prefix, auds in by_path:
            if path_under(path, prefix) and (best is None or len(prefix) > len(best[0])):
                best = (prefix, auds)
        if best is None:
            return line_aud or None
        rest = path[len(best[0].rstrip("/")):].lstrip("/") if path.startswith(best[0].rstrip("/")) else ""
        seg = rest.split("/", 1)[0]
        out = []
        for x in best[1]:
            if "{segment}" in x:
                if not seg:
                    continue
                x = x.replace("{segment}", seg)
            out.append(x)
        return out

    def plan_of(claims, granted):
        if plan_cfg is None:
            return ""
        v = claims.get(plan_cfg["claim"])
        if isinstance(v, str) and v and (not plan_cfg.get("scope") or plan_cfg["scope"] in granted) \
                and (not plan_cfg.get("values") or v in plan_cfg["values"]):
            return v
        return plan_cfg.get("otherwise") or ""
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
        want = audiences_for(ex.path)
        if want is not None and not ((isinstance(aud, str) and aud in want) or (isinstance(aud, list) and any(x in want for x in aud))):
            return {}
        granted = set(claims.get("scp") or []) | set(str(claims.get("scope") or "").split())
        if any(s not in granted for s in c.get("scopes") or []):
            return {"insufficient_scope": True}
        plan = plan_of(claims, granted)
        return {"consumer": claims.get("sub") or "jwt", "plan": plan, "limits": plans(plan)}

    return check
