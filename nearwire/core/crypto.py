"""Applied cryptography primitives and authenticated framing for NearWire.

Protocol summary:
    - Ephemeral X25519 key exchange (all-zero shared secret rejected)
    - HMAC-SHA256 proof of QR pairing secret `s`
    - HKDF-SHA256 key schedule deriving separate directional keys (k_c2h, k_h2c, sas_key)
    - 6-digit SAS computed locally over the handshake transcript (never transmitted)
    - AES-GCM-256 frames with 4-byte direction prefix + 8-byte BE counter nonce
    - AAD = utf8(session_id) || 14-byte binary header
"""

import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from nearwire.core.framing import (
    FLAG_FINAL,
    FLAG_NONE,
    FRAME_CONTROL,
    FRAME_DATA,
    FrameHeader,
    FramingError,
    pack_header,
    split_frame,
)

PREFIX_C2H = b"C2H\x00"
PREFIX_H2C = b"H2C\x00"
PAIRING_SECRET_LEN = 16
_KEY_LEN = 32
_PREFIX_LEN = 4
_ZERO_32 = b"\x00" * 32


class CryptoError(Exception):
    """Raised when a cryptographic operation, key validation, or frame verification fails."""


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    """Decode padded or unpadded URL-safe base64 into bytes."""
    if not isinstance(s, str):
        raise CryptoError("Expected base64url string")
    padded = s + ("=" * (-len(s) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise CryptoError(f"Invalid base64url input: {exc}") from exc


def generate_pairing_secret() -> bytes:
    """Generate a 128-bit random pairing secret for the QR URL fragment."""
    return os.urandom(PAIRING_SECRET_LEN)


def generate_x25519_keypair() -> tuple[bytes, bytes]:
    """Generate an ephemeral X25519 keypair, returning (private_raw_32, public_raw_32)."""
    priv = X25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_bytes, pub_bytes


def x25519_public_from_private(priv_bytes: bytes) -> bytes:
    """Derive the 32-byte raw X25519 public key from a 32-byte raw private key."""
    if len(priv_bytes) != _KEY_LEN:
        raise CryptoError(f"X25519 private key must be {_KEY_LEN} bytes, got {len(priv_bytes)}")
    try:
        priv = X25519PrivateKey.from_private_bytes(priv_bytes)
    except ValueError as exc:
        raise CryptoError(f"Invalid X25519 private key: {exc}") from exc
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def x25519_shared_secret(priv_bytes: bytes, peer_pub_bytes: bytes) -> bytes:
    """Compute X25519 shared secret, rejecting invalid lengths and all-zero outputs."""
    if len(priv_bytes) != _KEY_LEN:
        raise CryptoError(f"X25519 private key must be {_KEY_LEN} bytes, got {len(priv_bytes)}")
    if len(peer_pub_bytes) != _KEY_LEN:
        raise CryptoError(f"X25519 peer public key must be {_KEY_LEN} bytes, got {len(peer_pub_bytes)}")
    try:
        priv = X25519PrivateKey.from_private_bytes(priv_bytes)
        peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared = priv.exchange(peer_pub)
    except ValueError as exc:
        raise CryptoError(f"X25519 exchange failed: {exc}") from exc
    if hmac.compare_digest(shared, _ZERO_32):
        raise CryptoError("Rejected low-order X25519 public key (all-zero shared secret)")
    return shared


def compute_handshake_proof(pairing_secret: bytes, client_pub: bytes) -> bytes:
    """Compute HMAC-SHA256 proof showing the client possesses the QR pairing secret."""
    return hmac.new(pairing_secret, client_pub, hashlib.sha256).digest()


def verify_handshake_proof(pairing_secret: bytes, client_pub: bytes, proof: bytes) -> bool:
    """Verify the client's HMAC-SHA256 handshake proof in constant time."""
    expected = compute_handshake_proof(pairing_secret, client_pub)
    return hmac.compare_digest(expected, proof)


def compute_transcript_hash(host_pub: bytes, client_pub: bytes, session_id: str) -> bytes:
    """Compute SHA-256(host_pub || client_pub || utf8(session_id))."""
    hasher = hashlib.sha256()
    hasher.update(host_pub)
    hasher.update(client_pub)
    hasher.update(session_id.encode("utf-8"))
    return hasher.digest()


@dataclass(frozen=True, slots=True)
class DerivedKeys:
    k_c2h: bytes
    k_h2c: bytes
    sas_key: bytes


def derive_session_keys(
    shared_secret: bytes,
    pairing_secret: bytes,
    transcript_hash: bytes,
) -> DerivedKeys:
    """Derive directional AES-GCM keys and SAS key via HKDF-SHA256."""
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=96,
        salt=pairing_secret,
        info=transcript_hash,
    ).derive(shared_secret)
    return DerivedKeys(
        k_c2h=okm[0:32],
        k_h2c=okm[32:64],
        sas_key=okm[64:96],
    )


def compute_sas(sas_key: bytes, transcript_hash: bytes) -> str:
    """Compute a 6-digit zero-padded Short Authentication String locally."""
    mac = hmac.new(sas_key, transcript_hash, hashlib.sha256).digest()
    code = int.from_bytes(mac[:4], "big") % 1_000_000
    return f"{code:06d}"


def build_nonce(prefix: bytes, counter: int) -> bytes:
    """Construct a 12-byte AES-GCM nonce: 4-byte direction prefix || 8-byte BE counter."""
    if len(prefix) != _PREFIX_LEN:
        raise CryptoError(f"Nonce prefix must be {_PREFIX_LEN} bytes, got {len(prefix)}")
    if isinstance(counter, bool) or not (0 <= counter < (1 << 64)):
        raise CryptoError(f"Nonce counter out of uint64 range: {counter!r}")
    return prefix + counter.to_bytes(8, "big")


def build_aad(session_id: str, header_bytes: bytes) -> bytes:
    """Construct AES-GCM AAD: utf8(session_id) || 14-byte header."""
    return session_id.encode("utf-8") + header_bytes


@dataclass(frozen=True, slots=True)
class DecryptedFrame:
    header: FrameHeader
    plaintext: bytes


class DirectionalCipher:
    """Single-direction AES-GCM-256 frame cipher with strictly monotonic counter nonces."""

    def __init__(self, key: bytes, prefix: bytes, session_id: str) -> None:
        if len(key) != _KEY_LEN:
            raise CryptoError(f"AES-GCM key must be {_KEY_LEN} bytes, got {len(key)}")
        if len(prefix) != _PREFIX_LEN:
            raise CryptoError(f"Nonce prefix must be {_PREFIX_LEN} bytes, got {len(prefix)}")
        self._aesgcm = AESGCM(key)
        self._prefix = prefix
        self._session_id = session_id
        self._counter = 0

    @property
    def counter(self) -> int:
        return self._counter

    def encrypt_frame(
        self,
        frame_type: int,
        file_id: int,
        chunk_index: int,
        flags: int,
        plaintext: bytes,
    ) -> bytes:
        try:
            header_bytes = pack_header(frame_type, file_id, chunk_index, flags)
        except FramingError as exc:
            raise CryptoError(str(exc)) from exc
        nonce = build_nonce(self._prefix, self._counter)
        aad = build_aad(self._session_id, header_bytes)
        ct_and_tag = self._aesgcm.encrypt(nonce, plaintext, aad)
        self._counter += 1
        return header_bytes + ct_and_tag

    def decrypt_frame(self, raw_frame: bytes) -> DecryptedFrame:
        try:
            header_bytes, header, ct_and_tag = split_frame(raw_frame)
        except FramingError as exc:
            raise CryptoError(str(exc)) from exc
        nonce = build_nonce(self._prefix, self._counter)
        aad = build_aad(self._session_id, header_bytes)
        try:
            plaintext = self._aesgcm.decrypt(nonce, ct_and_tag, aad)
        except InvalidTag as exc:
            raise CryptoError("AES-GCM authentication failed (tampered, replayed, or out-of-order frame)") from exc
        self._counter += 1
        return DecryptedFrame(header=header, plaintext=plaintext)


class SessionChannel:
    """Bidirectional authenticated session channel for encrypted data and control frames."""

    def __init__(self, send_cipher: DirectionalCipher, recv_cipher: DirectionalCipher) -> None:
        self._send = send_cipher
        self._recv = recv_cipher
        self._send_control_seq = 0
        self._recv_control_seq = 0

    @classmethod
    def for_host(cls, session_id: str, keys: DerivedKeys) -> "SessionChannel":
        return cls(
            send_cipher=DirectionalCipher(keys.k_h2c, PREFIX_H2C, session_id),
            recv_cipher=DirectionalCipher(keys.k_c2h, PREFIX_C2H, session_id),
        )

    @classmethod
    def for_client(cls, session_id: str, keys: DerivedKeys) -> "SessionChannel":
        return cls(
            send_cipher=DirectionalCipher(keys.k_c2h, PREFIX_C2H, session_id),
            recv_cipher=DirectionalCipher(keys.k_h2c, PREFIX_H2C, session_id),
        )

    def encrypt_data(
        self,
        file_id: int,
        chunk_index: int,
        plaintext: bytes,
        is_final: bool = False,
    ) -> bytes:
        flags = FLAG_FINAL if is_final else FLAG_NONE
        return self._send.encrypt_frame(FRAME_DATA, file_id, chunk_index, flags, plaintext)

    def encrypt_control(self, message: dict) -> bytes:
        encoded = json.dumps(message, separators=(",", ":")).encode("utf-8")
        frame = self._send.encrypt_frame(
            FRAME_CONTROL,
            0,
            self._send_control_seq,
            FLAG_NONE,
            encoded,
        )
        self._send_control_seq += 1
        return frame

    def decrypt(self, raw_frame: bytes) -> tuple[FrameHeader, bytes | dict]:
        decrypted = self._recv.decrypt_frame(raw_frame)
        if decrypted.header.frame_type == FRAME_CONTROL:
            if decrypted.header.chunk_index != self._recv_control_seq:
                raise CryptoError(
                    f"Control frame sequence mismatch: expected {self._recv_control_seq}, "
                    f"got {decrypted.header.chunk_index}"
                )
            try:
                payload = json.loads(decrypted.plaintext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CryptoError(f"Invalid encrypted control payload: {exc}") from exc
            if not isinstance(payload, dict):
                raise CryptoError("Encrypted control payload must be a JSON object")
            self._recv_control_seq += 1
            return decrypted.header, payload
        return decrypted.header, decrypted.plaintext
