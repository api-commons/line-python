"""The line command.

    line <config>                  run a line (also: line run <config>)
    line init --from <source>      write a commented configuration
    line check <config> [--json]   would it start? if not, why, and how to fix it
    line explain <config> [--json]
    line mcp                       the same, as an MCP server over stdio
"""
import argparse
import json
import sys

from . import SPEC_VERSION, create_line, load


def emit(as_json, value, text):
    print(json.dumps(value) if as_json else text, end="\n" if as_json else "")


def main():
    argv = sys.argv[1:]
    if argv and argv[0] == "mcp":
        from .mcp import serve
        serve()
        return
    cmd = "run"
    if argv and argv[0] in ("run", "init", "check", "explain"):
        cmd, argv = argv[0], argv[1:]
    p = argparse.ArgumentParser(prog="line", description="Line: a composable edge.")
    p.add_argument("config", nargs="?", help="path to the line configuration (YAML or JSON)")
    p.add_argument("--config", dest="config_flag")
    p.add_argument("--version", action="store_true")
    p.add_argument("--json", action="store_true", help="answer in JSON")
    p.add_argument("--from", dest="frm", default="", help="init: an OpenAPI, an APIs.json, or the URL of an API")
    p.add_argument("--out", default="line.yaml", help="init: the file to write")
    p.add_argument("--mode", default="reverse", help="init: reverse or forward")
    p.add_argument("--upstream", default="", help="init: the API's URL, when the source does not name one")
    p.add_argument("--force", action="store_true", help="init: replace an existing file")
    p.add_argument("--direction", default="", help="init: consumed for a reverse line in front of a provider your application calls")
    args = p.parse_args(argv)
    if args.version:
        print(f"line-python, Line specification {SPEC_VERSION}")
        return
    path = args.config_flag or args.config
    usage = "usage: line [run|check|explain] <config> | line init --from <source>"

    if cmd == "init":
        from .cli import init
        try:
            res = init(args.frm, args.out, args.mode, args.upstream, args.force, args.direction)
        except Exception as e:
            emit(args.json, {"error": str(e)}, f"line init: {e}\n")
            sys.exit(1)
        emit(args.json, res, f"wrote {res['written']}\nnext:\n  " + "\n  ".join(res["next"]) + "\n")
        return
    if not path:
        print(usage, file=sys.stderr)
        sys.exit(2)
    if cmd == "check":
        from .cli import check
        issues = check(path)
        if not issues:
            emit(args.json, {"valid": True, "errors": []}, f"{path}: this line would start\n")
            return
        text = f"{path}: this line would refuse to start\n" + "".join(
            f"  {i['path']}: {i['message']}\n    fix: {i['fix']}\n" for i in issues)
        emit(args.json, {"valid": False, "errors": issues}, text)
        sys.exit(1)
    if cmd == "explain":
        from .cli import explain, explain_text
        try:
            config = load(path)
        except Exception as e:
            print(f"line explain: {e} (run line check for how to fix it)", file=sys.stderr)
            sys.exit(1)
        e = explain(config)
        emit(args.json, e, explain_text(e))
        return
    try:
        config = load(path)
        server = create_line(config)
    except Exception as e:
        print(f"line: refusing to start: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"line: {config['mode']} mode on {config['listen']}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
