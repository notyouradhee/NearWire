import argparse
from pathlib import Path
import sys
import tempfile
import threading

import segno
import uvicorn

from nearwire.core.netinfo import get_lan_ip, is_rfc1918
from nearwire.core.state import SessionManager, StateTransitionError
from nearwire.core.tls import generate_self_signed_cert
from nearwire.server.app import create_app
from nearwire.server.security import TransferLimits


def print_qr_code(url: str, display_label: str | None = None) -> None:
    qr = segno.make(url)
    label = display_label if display_label is not None else url
    print(f"\nScan this QR code with your phone to pair with NearWire:\n  {label}\n")
    qr.terminal(compact=True)
    print()


def prompt_sas_approval(
    manager: SessionManager,
    session_id: str,
    sas_code: str,
    device_name: str,
    input_fn=input,
) -> None:
    """Display the locally derived 6-digit SAS code and prompt the host user to approve."""
    formatted = f"{sas_code[:3]} {sas_code[3:]}"
    print("\n" + "=" * 44)
    print(f"  Pairing request from: {device_name}")
    print(f"  Verification code (SAS):  {formatted}")
    print("  Confirm this matches the phone screen.")
    print("=" * 44)
    try:
        answer = input_fn("Approve this device? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = "n"

    session = manager.get_session(session_id)
    if session is None or session.status != "AWAITING_SAS":
        return

    try:
        if answer in ("y", "yes"):
            manager.approve_session(session_id)
            print("Pairing approved. Encrypted channel active.\n")
        else:
            manager.reject_session(session_id)
            print("Pairing rejected.\n")
    except StateTransitionError:
        pass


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
    start_parser.add_argument(
        "--dest",
        type=str,
        default=str(Path.cwd() / "nearwire_received"),
        help="Directory to save received files (default: ./nearwire_received).",
    )
    start_parser.add_argument(
        "--max-file-gb",
        type=float,
        default=10.0,
        help="Maximum allowed single-file upload size in GiB (default: 10).",
    )
    start_parser.add_argument(
        "--mobile-warn-mb",
        type=int,
        default=500,
        help="Mobile browser receive warning threshold in MiB (default: 500).",
    )
    start_parser.add_argument(
        "--tls",
        action="store_true",
        default=False,
        help="Serve HTTPS/WSS with an ephemeral self-signed certificate.",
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

    dest_dir = Path(args.dest).expanduser().resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)

    limits = TransferLimits(
        max_file_size_bytes=int(args.max_file_gb * 1024 * 1024 * 1024),
        mobile_receive_warn_bytes=int(args.mobile_warn_mb * 1024 * 1024),
    )
    allowed_hosts = {
        host,
        f"{host}:{args.port}",
        "127.0.0.1",
        f"127.0.0.1:{args.port}",
        "localhost",
        f"localhost:{args.port}",
        "[::1]",
        f"[::1]:{args.port}",
    }

    def _on_sas_ready(session_id: str, sas_code: str, device_name: str) -> None:
        t = threading.Thread(
            target=prompt_sas_approval,
            args=(manager, session_id, sas_code, device_name),
            daemon=True,
        )
        t.start()

    def _on_text_received(_session_id: str, text: str) -> None:
        print(f"\n[NearWire Note] {text}\n")

    manager = SessionManager(on_sas_ready=_on_sas_ready, on_text_received=_on_text_received)
    session, _ = manager.create_session()
    scheme = "https" if args.tls else "http"
    base_url = f"{scheme}://{host}:{args.port}"
    pairing_url = manager.build_pairing_url(base_url, session.session_id)
    app = create_app(
        session_manager=manager,
        upload_dir=str(dest_dir),
        limits=limits,
        allowed_hosts=allowed_hosts,
    )

    print(f"Saving received files to: {dest_dir}")
    if args.tls:
        with tempfile.TemporaryDirectory(prefix="nearwire_tls_") as tls_dir:
            bundle = generate_self_signed_cert(host, tls_dir)
            print("TLS enabled (ephemeral self-signed certificate)")
            print(f"  SHA-256 fingerprint: {bundle.sha256_fingerprint}")
            print("  Accept the browser certificate warning after verifying this fingerprint.")
            # Keep the pairing secret out of plain terminal scrollback logs; encode it only in the QR.
            print_qr_code(pairing_url, display_label=f"{base_url}/ (pairing secret encoded in QR)")
            uvicorn.run(
                app,
                host=host,
                port=args.port,
                ssl_certfile=str(bundle.cert_path),
                ssl_keyfile=str(bundle.key_path),
            )
    else:
        # Keep the pairing secret out of plain terminal scrollback logs; encode it only in the QR.
        print_qr_code(pairing_url, display_label=f"{base_url}/ (pairing secret encoded in QR)")
        uvicorn.run(app, host=host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
