"""Ephemeral self-signed ECDSA P-256 TLS certificate generation for `nearwire start --tls`."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass(frozen=True, slots=True)
class TLSCertBundle:
    cert_path: Path
    key_path: Path
    sha256_fingerprint: str


def format_fingerprint(raw: bytes) -> str:
    """Format digest bytes as colon-separated uppercase hex (AA:BB:CC:...)."""
    return ":".join(f"{b:02X}" for b in raw)


def generate_self_signed_cert(
    host_ip: str,
    output_dir: Path | str,
    valid_days: int = 1,
) -> TLSCertBundle:
    """Generate an ephemeral self-signed ECDSA P-256 certificate for HTTPS/WSS LAN serving."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    private_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"NearWire Local ({host_ip})")]
    )

    san_entries: list[x509.GeneralName] = []
    seen_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()

    try:
        parsed_ip = ipaddress.ip_address(host_ip)
        san_entries.append(x509.IPAddress(parsed_ip))
        seen_ips.add(parsed_ip)
    except ValueError:
        san_entries.append(x509.DNSName(host_ip))

    loopback = ipaddress.IPv4Address("127.0.0.1")
    if loopback not in seen_ips:
        san_entries.append(x509.IPAddress(loopback))
    san_entries.append(x509.DNSName("localhost"))

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    cert_path = out_dir / "cert.pem"
    key_path = out_dir / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    fingerprint = format_fingerprint(cert.fingerprint(hashes.SHA256()))
    return TLSCertBundle(cert_path=cert_path, key_path=key_path, sha256_fingerprint=fingerprint)
