"""cors: cross-origin access, answered at the line."""
from . import duration, strict
from ..config import ConfigError

DEFAULT_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]


def build(block, setup):
    strict(block, {"origins", "methods", "headers", "credentials", "maxAge"}, "modules.cors")
    origins = block.get("origins")
    if not isinstance(origins, list) or not origins:
        raise ConfigError("modules.cors.origins: at least one is required")
    max_age = duration(block.get("maxAge"), "modules.cors.maxAge")
    methods = block.get("methods") or DEFAULT_METHODS
    credentials = bool(block.get("credentials"))
    wildcard = "*" in origins

    def allow_origin(ex, origin):
        ex.add_response_header("Access-Control-Allow-Origin", "*" if wildcard and not credentials else origin)
        if credentials:
            ex.add_response_header("Access-Control-Allow-Credentials", "true")
        ex.add_response_header("Vary", "Origin")

    def cors(ex, next):
        origin = ex.header("origin")
        if not origin:
            return next()
        allowed = wildcard or origin in origins
        if ex.method == "OPTIONS" and ex.header("access-control-request-method"):
            if not allowed:
                return ex.problem(403, "Forbidden", f"origin {origin} is not allowed")
            allow_origin(ex, origin)
            ex.add_response_header("Access-Control-Allow-Methods", ", ".join(methods))
            headers = ", ".join(block["headers"]) if block.get("headers") else ex.header("access-control-request-headers")
            if headers:
                ex.add_response_header("Access-Control-Allow-Headers", headers)
            if max_age:
                ex.add_response_header("Access-Control-Max-Age", str(int(max_age)))
            return ex.respond(204)
        if allowed:
            allow_origin(ex, origin)
        next()

    return cors
