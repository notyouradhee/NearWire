import ipaddress
from pathlib import Path
import ssl
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from nearwire.cli import main
from nearwire.core.tls import format_fingerprint, generate_self_signed_cert


def test_generate_self_signed_cert_san_and_ssl_context(tmp_path):
    bundle = generate_self_signed_cert("192.168.1.50", tmp_path)
    assert bundle.cert_path.exists()
    assert bundle.key_path.exists()

    cert = x509.load_pem_x509_certificate(bundle.cert_path.read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    ips = set(san.get_values_for_type(x509.IPAddress))
    dns = set(san.get_values_for_type(x509.DNSName))
    assert ipaddress.IPv4Address("192.168.1.50") in ips
    assert ipaddress.IPv4Address("127.0.0.1") in ips
    assert "localhost" in dns

    expected_fp = format_fingerprint(cert.fingerprint(hashes.SHA256()))
    assert bundle.sha256_fingerprint == expected_fp
    assert len(bundle.sha256_fingerprint.split(":")) == 32

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(bundle.cert_path), keyfile=str(bundle.key_path))


def test_cli_start_with_tls_flag(tmp_path, capsys):
    captured = {}

    def fake_run(app, **kwargs):
        captured["kwargs"] = kwargs
        captured["cert_exists"] = Path(kwargs["ssl_certfile"]).exists()
        captured["key_exists"] = Path(kwargs["ssl_keyfile"]).exists()

    with patch("uvicorn.run", side_effect=fake_run), patch("nearwire.cli.print_qr_code") as mock_qr:
        rc = main(
            [
                "start",
                "--host",
                "192.168.1.50",
                "--port",
                "8443",
                "--tls",
                "--dest",
                str(tmp_path),
            ]
        )

    assert rc == 0
    qr_url = mock_qr.call_args.args[0]
    assert qr_url.startswith("https://192.168.1.50:8443/#sid=")
    assert captured["cert_exists"] is True
    assert captured["key_exists"] is True
    # Temp cert directory cleaned up after server returns
    assert not Path(captured["kwargs"]["ssl_certfile"]).exists()
    out = capsys.readouterr().out
    assert "SHA-256 fingerprint:" in out
