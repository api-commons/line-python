"""auth: API keys and JWTs. JWT verification needs the jwt extra (cryptography)."""
import base64
import hmac
import json
import re
import threading
import time
from urllib.parse import parse_qs

import yaml

from . import read_source, sha256_hex, strict
from ..config import ConfigError

LEEWAY = 60


def build(block, setup):
    strict(block, {"apiKey", "jwt"}, "modules.auth")
    methods, challenge = [], ""
    if "apiKey" in block:
        methods.append(api_key(block["apiKey"]))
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
                return next()
            scope_short = scope_short or v.get("insufficient_scope", False)
        if scope_short:
            ex.add_response_header("WWW-Authenticate", f'Bearer error="insufficient_scope", scope="{" ".join(block["jwt"]["scopes"])}"')
            return ex.problem(403, "Forbidden", "the token lacks a required scope")
        ex.add_response_header("WWW-Authenticate", challenge)
        ex.problem(401, "Unauthorized", "a valid credential is required")

    return auth


def api_key(c):
    strict(c, {"in", "name", "keys"}, "modules.auth.apiKey")
    if c.get("in") not in ("header", "query") or not c.get("name") or not c.get("keys"):
        raise ConfigError("modules.auth.apiKey: needs in (header or query), name and keys")
    try:
        doc = yaml.safe_load(read_source(c["keys"]))
    except Exception as e:
        raise ConfigError(f"modules.auth.apiKey.keys: {e}") from e
    keys = (doc or {}).get("keys") or []
    for i, k in enumerate(keys):
        if not isinstance(k, dict) or not k.get("consumer") or bool(k.get("key")) == bool(k.get("sha256")):
            raise ConfigError(f"modules.auth.apiKey.keys[{i}]: needs a consumer and exactly one of key or sha256")

    def check(ex):
        if c["in"] == "header":
            presented = ex.header(c["name"])
        else:
            presented = (parse_qs(ex.query).get(c["name"]) or [None])[0]
        if not presented:
            return {}
        digest = sha256_hex(presented)
        for k in keys:
            if (k.get("key") and hmac.compare_digest(k["key"], presented)) or \
               (k.get("sha256") and hmac.compare_digest(k["sha256"].lower(), digest)):
                return {"consumer": k["consumer"]}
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
