"""The core proxy: reverse or forward, and the module chain around it."""
import http.client
import json
import select
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .modules import ORDER, factory

HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "transfer-encoding", "upgrade"}


class Timeout(Exception):
    pass


class Exchange:
    """One request crossing the line, as modules see it."""

    def __init__(self, handler):
        self.handler = handler
        self.method = handler.command
        self.target = handler.path
        self.headers = handler.headers  # case-insensitive
        self.client_ip = handler.client_address[0]
        self.state = {}  # e.g. "consumer", set by auth
        self.response_headers = []  # added by modules, sent with whatever response follows
        self.status = None
        self._body = None
        self.observers = []  # objects with start(status, content_type) and chunk(bytes), e.g. meter

    @property
    def path(self):
        return urlsplit(self.target).path

    @property
    def query(self):
        return urlsplit(self.target).query

    def header(self, name):
        return self.headers.get(name)

    def set_header(self, name, value):
        del self.headers[name]
        self.headers[name] = value

    def add_response_header(self, name, value):
        self.response_headers = [(k, v) for k, v in self.response_headers if k.lower() != name.lower() or k.lower() == "vary"]
        self.response_headers.append((name, value))

    def body(self):
        """The request body, read once: Content-Length or chunked."""
        if self._body is None:
            rfile = self.handler.rfile
            if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
                parts = []
                while True:
                    size = int(rfile.readline().split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        while rfile.readline() not in (b"\r\n", b"\n", b""):
                            pass
                        break
                    parts.append(rfile.read(size))
                    rfile.readline()
                self._body = b"".join(parts)
            else:
                length = int(self.headers.get("content-length") or 0)
                self._body = rfile.read(length) if length else b""
        return self._body

    def _start(self, status, content_type):
        for o in self.observers:
            o.start(status, content_type or "")

    def _chunk(self, data):
        for o in self.observers:
            o.chunk(data)

    def respond(self, status, headers=(), body=b""):
        h = self.handler
        self.status = status
        self._start(status, next((v for k, v in list(headers) + self.response_headers if k.lower() == "content-type"), ""))
        h.send_response_only(status)
        sent = set()
        for k, v in list(headers) + self.response_headers:
            h.send_header(k, v)
            sent.add(k.lower())
        if "content-length" not in sent:
            h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        if body and self.method != "HEAD":
            h.wfile.write(body)
            self._chunk(body)

    def problem(self, status, title, detail):
        """An RFC 9457 Problem Details response."""
        body = json.dumps({"type": "about:blank", "title": title, "status": status, "detail": detail}).encode()
        self.respond(status, [("Content-Type", "application/problem+json")], body)


def is_loopback(ip):
    return ip == "::1" or ip.startswith("127.") or ip.startswith("::ffff:127.")


def end_to_end(items):
    items = list(items)
    named = {s.strip().lower() for k, v in items if k.lower() == "connection" for s in v.split(",")}
    return [(k, v) for k, v in items if k.lower() not in HOP and k.lower() not in named]


def forwarded(ex):
    ip = ex.client_ip
    if ":" in ip:
        ip = f"[{ip}]"
    el = f'for="{ip}";proto=http;host="{ex.header("host") or ""}"'
    prior = ex.header("forwarded")
    return f"{prior}, {el}" if prior else el


def send(ex, scheme, host, port, path, options):
    """Send the exchange to an origin and stream the answer back."""
    headers = [(k, v) for k, v in end_to_end(ex.headers.items()) if k.lower() not in ("host", "forwarded", "content-length")]
    headers += [("Host", host if port in (80, 443) else f"{host}:{port}"), ("Forwarded", forwarded(ex))]
    body = ex.body()
    if body or ex.method in ("POST", "PUT", "PATCH"):
        headers.append(("Content-Length", str(len(body))))
    try:
        try:
            sock = socket.create_connection((host, port), timeout=options.get("connect_timeout") or 30)
        except socket.timeout as e:
            raise Timeout(f"no connection within {options.get('connect_timeout')} s") from e
        if scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        sock.settimeout(options.get("upstream_timeout") or None)
        conn = http.client.HTTPConnection(host, port)
        conn.sock = sock
        conn.putrequest(ex.method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in headers:
            conn.putheader(k, v)
        conn.endheaders(body or None)
        try:
            up = conn.getresponse()
        except socket.timeout as e:
            raise Timeout(f"no response within {options.get('upstream_timeout')} s") from e
        sock.settimeout(None)
    except Timeout as e:
        return ex.problem(504, "Gateway Timeout", str(e))
    except (OSError, http.client.HTTPException) as e:
        return ex.problem(502, "Bad Gateway", str(e) or e.__class__.__name__)
    try:
        relay(ex, up)
    finally:
        conn.close()


def relay(ex, up):
    h = ex.handler
    ex.status = up.status
    ex._start(up.status, up.getheader("content-type") or "")
    h.send_response_only(up.status, up.reason)
    names = set()
    for k, v in end_to_end(up.getheaders()) + ex.response_headers:
        h.send_header(k, v)
        names.add(k.lower())
    no_body = ex.method == "HEAD" or up.status in (204, 304) or 100 <= up.status < 200
    chunked = not no_body and "content-length" not in names
    if chunked:
        h.send_header("Transfer-Encoding", "chunked")
    h.end_headers()
    if no_body:
        return
    while chunk := up.read1(65536):
        h.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk) if chunked else chunk)
        h.wfile.flush()
        ex._chunk(chunk)
    if chunked:
        h.wfile.write(b"0\r\n\r\n")


def tunnel(handler, options):
    host, _, port = handler.path.rpartition(":")
    try:
        upstream = socket.create_connection((host.strip("[]"), int(port)), timeout=options.get("connect_timeout") or 30)
    except (OSError, ValueError):
        handler.send_response_only(502)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return
    upstream.settimeout(None)
    handler.send_response_only(200, "Connection Established")
    handler.end_headers()
    handler.wfile.flush()
    client = handler.connection
    pending = handler.rfile.peek() if hasattr(handler.rfile, "peek") else b""
    if pending:
        upstream.sendall(handler.rfile.read(len(pending)))
    socks = [client, upstream]
    try:
        while True:
            ready, _, _ = select.select(socks, [], [], 60)
            if not ready:
                break
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (upstream if s is client else client).sendall(data)
    finally:
        upstream.close()
        handler.close_connection = True


def implied(name, mods, floor):
    """Whether a module the line did not declare runs anyway: rateLimit does when a
    boundary sets limits, or when API keys may carry plan limits."""
    if name != "rateLimit":
        return False
    if floor and floor["limits"]:
        return True
    auth = mods.get("auth")
    return isinstance(auth, dict) and auth.get("apiKey") is not None


def build(config, mods, floor=None):
    """The module chain and core options for one combination of line and boundary floor."""
    import threading
    # options["done"] is set when a boundary refresh replaces this build; modules stop background work then.
    options = {"done": threading.Event()}
    options["endpoints"] = {}  # path -> fn(ex): answered for GET from loopback clients only
    # in_force: every module this build runs, in order, declared or applied by the boundary
    in_force = [n for n in ORDER if n in mods or implied(n, mods, floor)]
    setup = {"config": config, "options": options, "boundary": floor, "done": options["done"], "endpoints": options["endpoints"], "in_force": in_force}
    for sh in (floor or {}).get("shared") or []:
        sh.start(options["done"])
    chain = []
    for name in ORDER:
        if name not in mods and not implied(name, mods, floor):
            continue
        try:
            mw = factory(name)(mods.get(name), setup)
        except Exception:
            options["done"].set()
            raise
        if mw:
            chain.append(mw)
    return chain, options


def create_line(config):
    """Build the server for a validated configuration: core proxy plus declared modules."""
    from .boundary import start
    if config.get("hub"):
        from .hub import start as start_hub
        start_hub(config["hub"])
    current = [None]  # (chain, options), swapped whole by a boundary refresh
    if config.get("boundary"):
        current[0] = start(config, lambda built: current.__setitem__(0, built))
    else:
        current[0] = build(config, config.get("modules") or {})
    options = current[0][1]

    def core(ex, options):
        if config["mode"] == "reverse":
            routed = options["target"](ex.path) if options.get("target") else None
            base = urlsplit(routed[0] if routed else config["upstream"])
            path = routed[1] if routed else ex.path
            full = base.path.rstrip("/") + path + (f"?{ex.query}" if ex.query else "")
            port = base.port or (443 if base.scheme == "https" else 80)
            return send(ex, base.scheme, base.hostname, port, full or "/", options)
        u = urlsplit(ex.target)
        if u.scheme not in ("http", "https"):
            return ex.problem(400, "Bad Request", "forward mode needs an absolute-form request or CONNECT")
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        send(ex, u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80), path, options)

    def handle(ex, i=0, built=None):
        chain, opts = built or current[0]
        if i == len(chain):
            return core(ex, opts)
        chain[i](ex, lambda: handle(ex, i + 1, (chain, opts)))

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "line-python"
        sys_version = ""

        def log_message(self, *args):
            pass

        def do_CONNECT(self):
            if config["mode"] != "forward":
                self.send_response_only(405)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            tunnel(self, current[0][1])

        def handle_one(self):
            ex = Exchange(self)
            if config.get("health") and ex.method in ("GET", "HEAD") and not urlsplit(ex.target).scheme and ex.path == config["health"]:
                return ex.respond(200, [("Content-Type", "application/json")], b'{"status":"ok"}')
            try:
                endpoint = current[0][1]["endpoints"].get(ex.path)
                if endpoint and ex.method == "GET" and not urlsplit(ex.target).scheme and is_loopback(ex.client_ip):
                    return endpoint(ex)
                handle(ex)
            except Exception as e:  # a module failing is the line's error, not a crash
                if ex.status is None:
                    ex.problem(500, "Internal Server Error", str(e))
            finally:
                for hook in ex.state.get("on_finish", []):
                    hook(ex)

        def __getattr__(self, name):
            if name.startswith("do_"):
                return self.handle_one
            raise AttributeError(name)

    host, _, port = config["listen"].rpartition(":")
    server = ThreadingHTTPServer((host or "", int(port)), Handler)
    server.daemon_threads = True
    if options.get("idle_timeout"):
        Handler.timeout = options["idle_timeout"]
    return server
