"""Run one line from a configuration file:  line <config.yaml>"""
import argparse
import sys

from . import SPEC_VERSION, create_line, load


def main():
    p = argparse.ArgumentParser(prog="line", description="Line: a composable edge.")
    p.add_argument("config", nargs="?", help="path to the line configuration (YAML or JSON)")
    p.add_argument("--config", dest="config_flag")
    p.add_argument("--version", action="store_true")
    args = p.parse_args()
    if args.version:
        print(f"line-python, Line specification {SPEC_VERSION}")
        return
    path = args.config_flag or args.config
    if not path:
        p.print_usage(sys.stderr)
        sys.exit(2)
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
