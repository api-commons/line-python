# line-python

The Python implementation of **[Line](https://github.com/api-commons/line-spec)**, a composable edge: a proxy with one setting, `reverse` or `forward`, and nothing else until you declare a module.

```sh
pip install apicommons-line            # core and every module except JWT verification
pip install 'apicommons-line[jwt]'     # adds JWT verification (cryptography)
line line.yaml
```

```yaml
line: "0.1"
mode: reverse
listen: ":8080"
upstream: https://api.example.com
```

Python 3.10+ standard library (`http.server`, `http.client`, `socket`, `ssl`); the only required dependency is PyYAML. A module's dependency comes with the module: JWT verification needs `cryptography`, installed by the `jwt` extra, and a configuration that declares `auth.jwt` without it is refused at startup.

## Status

Passes the full Line 0.1 conformance suite (190 of 190, every suite including `hub`: a `hub` declaration turns on telemetry, meter and the hub's signed consumer list, and its token goes only to the hub). Modules: `timeouts`, `cors`, `auth` (API key, JWT with RS256/ES256 from the issuer's published keys), `rateLimit` (IETF RateLimit headers), `routes` (prefix rules, OpenAPI operation matching), `telemetry` (OpenTelemetry traces, logs and metrics over OTLP/HTTP JSON, W3C Trace Context). `boundary` is provided (a signed, fetched boundary that the line keeps fresh). `routes.overlay` is not provided yet, so declaring it is a refusal to start, as the specification requires.

Each module is its own Python module under `apicommons_line/modules/`, imported only when a configuration declares it. Others can be added with `register(name, import_path)`.

The server is the standard library's threaded HTTP server: one thread per connection. That keeps the baseline dependency-free and easy to read; it is not tuned for high concurrency.

```sh
pip install -e '.[jwt]'
node ../line-spec/conformance/run.mjs --cmd "python -m apicommons_line {config}"
```

## License

Apache-2.0. The specification is in [line-spec](https://github.com/api-commons/line-spec).
