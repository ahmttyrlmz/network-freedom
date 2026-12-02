"""Command line interface."""
import argparse
import json
import sys

from .probe import diagnose


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect DNS, TCP and TLS connectivity")
    parser.add_argument("host", help="One hostname or IP address")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--no-tls", action="store_true", help="Skip TLS handshake")
    parser.add_argument("--json", action="store_true", help="Machine-readable report")
    args = parser.parse_args(argv)
    try:
        results = diagnose(args.host, args.port, args.timeout, not args.no_tls)
    except ValueError as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps({"host": args.host, "port": args.port, "checks": results},
                         ensure_ascii=False, indent=2))
    else:
        for result in results:
            status = "OK" if result["ok"] else "FAIL"
            print(f'{status:4} {result["stage"]:4} {result["elapsed_ms"]:9.2f} ms  {result["detail"]}')
        print("A failed check identifies a connectivity symptom, not proof of censorship.")
    return 0 if all(result["ok"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
