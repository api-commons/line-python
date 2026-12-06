"""line mcp: init, check, explain, module and usage as MCP tools over stdio
(newline-delimited JSON-RPC 2.0). See CLI.md."""
import json
import sys
import urllib.request

from . import SPEC_VERSION, load
from .cli import DOES, check, explain, init
from .modules import MODULES, ORDER

EXAMPLES = {
    "timeouts": "timeouts:\n  connect: 2s     # to reach the upstream\n  upstream: 30s   # for its answer (504 after)\n",
    "cors": "cors:\n  origins: [https://app.example.com]\n  credentials: false\n",
    "auth": "auth:\n  apiKey:\n    in: header\n    name: x-api-key\n    keys: file:./keys.json   # {\"keys\": [{\"consumer\": \"acme\", \"key\": \"...\"}]}\n",
    "rateLimit": "rateLimit:\n  limit: 100\n  window: 60s\n  key: consumer   # ip, consumer or global\n",
    "routes": "routes:\n  openapi: file:./openapi.yaml   # only its operations pass\n",
    "meter": "meter:\n  expose: /_line/usage\n  prices:                # first match wins; errors are never priced\n    - operation: createOrder\n      call: 0.01\n  plans:                 # or price AI calls from published plans, by model\n    url: https://raw.githubusercontent.com/api-evangelist/openai/main/plans/openai-plans-pricing.yml\n  budget: { limit: 50, window: 24h }   # 429 once spent\n",
    "telemetry": "telemetry:\n  otlp: http://127.0.0.1:4318   # an OpenTelemetry collector\n",
}

STR = {"type": "string"}


def _props(required, properties):
    s = {"type": "object", "properties": properties}
    if required:
        s["required"] = required
    return s


TOOLS = [
    {"name": "line_init", "description": "Write a commented Line configuration that starts as it is, from an OpenAPI, an APIs.json or the URL of an API (or for outbound calls, mode forward). Never overwrites without force.",
     "inputSchema": _props(["out"], {"from": STR, "out": STR, "mode": {"enum": ["reverse", "forward"]}, "upstream": STR, "direction": {"enum": ["produced", "consumed"], "description": "consumed: a reverse line in front of a provider your application calls"}, "force": {"type": "boolean"}})},
    {"name": "line_check", "description": "Would this line start? If not, every reason, with the setting it concerns and a fix to apply.",
     "inputSchema": _props(["config"], {"config": STR})},
    {"name": "line_explain", "description": "What this line does, module by module, in plain language.",
     "inputSchema": _props(["config"], {"config": STR})},
    {"name": "line_module", "description": "What a module does, a YAML block that turns it on, and where it is specified. Omit module for all of them.",
     "inputSchema": _props([], {"module": STR})},
    {"name": "line_usage", "description": "The economics a running line's meter reports: calls, errors, bytes, AI tokens and cost, by operation and consumer.",
     "inputSchema": _props([], {"url": STR})},
]


class ToolError(Exception):
    pass


def call_tool(name, a):
    a = a or {}
    if name == "line_init":
        try:
            return init(a.get("from") or "", a.get("out") or "line.yaml", a.get("mode") or "reverse", a.get("upstream") or "", bool(a.get("force")), a.get("direction") or "")
        except Exception as e:
            raise ToolError(str(e)) from e
    if name == "line_check":
        if not a.get("config"):
            raise ToolError("config is required: the path of a line configuration")
        issues = check(a["config"])
        return {"valid": False, "errors": issues} if issues else {"valid": True, "errors": []}
    if name == "line_explain":
        try:
            return explain(load(a.get("config") or ""))
        except Exception as e:
            raise ToolError(f"{e} (line_check says how to fix it)") from e
    if name == "line_module":
        want = (a.get("module") or "").lower()
        mods = [{"module": n, "does": DOES[n], "example": EXAMPLES[n],
                 "docs": f"https://github.com/api-commons/line-spec/blob/main/MODULES.md#{n.lower()}"}
                for n in ORDER if n in MODULES and (not want or want == n.lower())]
        if not mods:
            raise ToolError(f"{json.dumps(a.get('module'))} is not a module this build provides: {', '.join(ORDER)}")
        return {"modules": mods}
    if name == "line_usage":
        u = a.get("url") or "http://127.0.0.1:8080/_line/usage"
        try:
            with urllib.request.urlopen(u, timeout=5) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            raise ToolError(f"{u} did not answer with usage (HTTP {e.code}): is meter.expose set to this path?") from e
        except Exception as e:
            raise ToolError(f"no line answered at {u}: start it with `line <config>`, and give its meter an expose path ({e})") from e
        try:
            if status != 200:
                raise ValueError
            return json.loads(raw)
        except ValueError as e:
            raise ToolError(f"{u} did not answer with usage (HTTP {status}): is meter.expose set to this path?") from e
    raise ToolError(f"unknown tool {json.dumps(name)}")


def serve(inp=sys.stdin, out=sys.stdout):
    """Answer MCP requests until stdin closes."""
    def send(m):
        out.write(json.dumps({"jsonrpc": "2.0", **m}) + "\n")
        out.flush()

    for line in inp:
        if not line.strip():
            continue
        try:
            m = json.loads(line)
        except ValueError:
            send({"id": None, "error": {"code": -32700, "message": "parse error"}})
            continue
        if m.get("id") is None:
            continue  # a notification
        mid, method = m["id"], m.get("method")
        if method == "initialize":
            send({"id": mid, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "line", "version": SPEC_VERSION},
                "instructions": "Line is a gateway made of only the modules you declare. Start with line_init, make line_check pass (line_module explains each module), run `line <config>`, then read the economics with line_usage.",
            }})
        elif method == "ping":
            send({"id": mid, "result": {}})
        elif method == "tools/list":
            send({"id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            p = m.get("params") or {}
            try:
                result = call_tool(p.get("name"), p.get("arguments"))
                send({"id": mid, "result": {"structuredContent": result, "content": [{"type": "text", "text": json.dumps(result)}]}})
            except ToolError as e:
                send({"id": mid, "result": {"isError": True, "content": [{"type": "text", "text": str(e)}]}})
            except Exception as e:  # a tool failing is the tool's error, never the protocol's
                send({"id": mid, "result": {"isError": True, "content": [{"type": "text", "text": f"{e.__class__.__name__}: {e}"}]}})
        else:
            send({"id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}})
