import argparse
import sys

import segno
import uvicorn

from nearwire.core.netinfo import get_lan_ip, is_rfc1918
from nearwire.server.app import app


def print_qr_code(url: str) -> None:
    qr = segno.make(url)
    print(f"\nScan this QR code with your phone to connect to NearWire:\n  {url}\n")
    qr.terminal(compact=True)
    print()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nearwire",
        description="NearWire: Zero-install local network file transfer daemon",
    )
    subparsers = parser.add_subparsers(dest="command")

    start_parser = subparsers.add_parser(
        "start",
        help="Start the NearWire daemon on a private LAN interface",
    )
    start_parser.add_argument(
        "--host",
        type=str,
        default=None,
        help="RFC 1918 private IPv4 address (or 127.0.0.1) to bind to. Auto-detected if omitted.",
    )
    start_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to bind the FastAPI server to (default: 8000).",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    host = args.host
    if host is None:
        host = get_lan_ip() or "127.0.0.1"
    else:
        if host == "0.0.0.0" or (host != "127.0.0.1" and not is_rfc1918(host)):
            print(f"Error: Refusing to bind to non-RFC1918 address '{host}'.", file=sys.stderr)
            return 1

    url = f"http://{host}:{args.port}/"
    print_qr_code(url)
    uvicorn.run(app, host=host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
