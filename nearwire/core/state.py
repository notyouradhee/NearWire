"""Session registry, lifecycle state machine, and isolated in-memory secrets.

Security invariant (nearwire_spec.md Section 10):
    All secrets (pairing secret `s`, private keys, derived AES-GCM keys, and the
    local 6-digit SAS) live strictly inside `SessionSecrets`, a non-Pydantic
    object with `__slots__` and a redacted `__repr__`. They are never attached to
    `TransferSession` and can never appear in `model_dump()` / JSON serialization.
"""

import asyncio
from datetime import datetime, timezone
import time
from typing import Callable, Literal, Optional
import uuid

from pydantic import BaseModel, Field

from nearwire.core.crypto import (
    CryptoError,
    DerivedKeys,
    SessionChannel,
    b64url_encode,
    compute_sas,
    compute_transcript_hash,
    derive_session_keys,
    generate_pairing_secret,
    generate_x25519_keypair,
    verify_handshake_proof,
    x25519_shared_secret,
)

SessionStatus = Literal[
    "IDLE",
    "PAIRING",
    "AWAITING_SAS",
    "AUTHENTICATED",
    "TRANSFERRING",
    "COMPLETED",
    "FAILED",
]

VALID_TRANSITIONS: dict[str, set[str]] = {
    "IDLE": {"PAIRING", "FAILED"},
    "PAIRING": {"AWAITING_SAS", "FAILED"},
    "AWAITING_SAS": {"AUTHENTICATED", "FAILED"},
    "AUTHENTICATED": {"TRANSFERRING", "COMPLETED", "FAILED"},
    "TRANSFERRING": {"AUTHENTICATED", "COMPLETED", "FAILED"},
    "COMPLETED": set(),
    "FAILED": set(),
}


def now() -> datetime:
    """Return the current UTC timestamp (avoiding deprecated utcnow())."""
    return datetime.now(timezone.utc)


class FileMetadata(BaseModel):
    file_id: int
    filename: str
    size_bytes: int
    mime_type: str = "application/octet-stream"
    sha256_hash: str = ""
    chunk_size: int = 65536
    total_chunks: int


class TransferSession(BaseModel):
    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    status: SessionStatus = "IDLE"
    client_device_name: Optional[str] = None
    files: list[FileMetadata] = Field(default_factory=list)
    bytes_transferred: int = 0
    total_bytes: int = 0
    created_at: datetime = Field(default_factory=now)


class SessionSecrets:
    """Non-serializable in-memory container for ephemeral keys, pairing secret, and SAS."""

    __slots__ = (
        "host_priv",
        "host_pub",
        "pairing_secret",
        "client_pub",
        "derived_keys",
        "sas_code",
        "channel",
        "approval_event",
        "event_loop",
        "approved",
        "text_inbox",
        "outbound_queue",
    )

    def __init__(
        self,
        host_priv: bytes,
        host_pub: bytes,
        pairing_secret: bytes,
    ) -> None:
        self.host_priv: bytes = host_priv
        self.host_pub: bytes = host_pub
        self.pairing_secret: bytes = pairing_secret
        self.client_pub: Optional[bytes] = None
        self.derived_keys: Optional[DerivedKeys] = None
        self.sas_code: Optional[str] = None
        self.channel: Optional[SessionChannel] = None
        self.approval_event: asyncio.Event = asyncio.Event()
        self.event_loop: Optional[asyncio.AbstractEventLoop] = None
        self.approved: Optional[bool] = None
        self.text_inbox: list[dict[str, str]] = []
        self.outbound_queue: Optional[asyncio.Queue] = None

    def __repr__(self) -> str:
        return (
            "SessionSecrets("
            f"has_client_pub={self.client_pub is not None}, "
            f"has_keys={self.derived_keys is not None}, "
            f"has_sas={self.sas_code is not None}, "
            f"approved={self.approved!r})"
        )


class StateTransitionError(ValueError):
    """Raised when a session attempts an invalid state transition."""


class _SessionRecord:
    __slots__ = ("session", "secrets", "expires_at")

    def __init__(self, session: TransferSession, secrets: SessionSecrets, expires_at: float) -> None:
        self.session = session
        self.secrets = secrets
        self.expires_at = expires_at


class SessionManager:
    """In-memory registry enforcing one-use session lifecycle and SAS approval gates."""

    def __init__(
        self,
        on_sas_ready: Optional[Callable[[str, str, str], None]] = None,
        on_text_received: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self._records: dict[str, _SessionRecord] = {}
        self._on_sas_ready = on_sas_ready
        self._on_text_received = on_text_received

    def create_session(self, ttl_seconds: float = 300.0) -> tuple[TransferSession, SessionSecrets]:
        host_priv, host_pub = generate_x25519_keypair()
        pairing_secret = generate_pairing_secret()
        session = TransferSession(status="PAIRING")
        secrets = SessionSecrets(
            host_priv=host_priv,
            host_pub=host_pub,
            pairing_secret=pairing_secret,
        )
        expires_at = time.monotonic() + ttl_seconds
        self._records[session.session_id] = _SessionRecord(session, secrets, expires_at)
        return session, secrets

    def _require_record(self, session_id: str) -> _SessionRecord:
        record = self._records.get(session_id)
        if record is None:
            raise KeyError(f"Unknown session_id: {session_id}")
        return record

    def get_session(self, session_id: str) -> Optional[TransferSession]:
        record = self._records.get(session_id)
        return record.session if record is not None else None

    def get_secrets(self, session_id: str) -> Optional[SessionSecrets]:
        record = self._records.get(session_id)
        return record.secrets if record is not None else None

    def is_expired(self, session_id: str) -> bool:
        record = self._records.get(session_id)
        if record is None:
            return True
        return time.monotonic() >= record.expires_at

    def transition(self, session_id: str, new_status: SessionStatus) -> TransferSession:
        record = self._require_record(session_id)
        current = record.session.status
        allowed = VALID_TRANSITIONS.get(current, set())
        if new_status not in allowed:
            raise StateTransitionError(
                f"Invalid state transition for session {session_id}: {current} -> {new_status}"
            )
        record.session.status = new_status
        return record.session

    def complete_client_hello(
        self,
        session_id: str,
        client_pub: bytes,
        proof: bytes,
        device_name: str,
    ) -> str:
        record = self._require_record(session_id)
        session = record.session
        secrets = record.secrets

        if self.is_expired(session_id):
            if session.status != "FAILED":
                session.status = "FAILED"
            raise CryptoError("Session expired")

        if session.status != "PAIRING":
            if "FAILED" in VALID_TRANSITIONS.get(session.status, set()):
                session.status = "FAILED"
            raise CryptoError(f"Session not accepting CLIENT_HELLO in state {session.status}")

        if not verify_handshake_proof(secrets.pairing_secret, client_pub, proof):
            session.status = "FAILED"
            raise CryptoError("Invalid handshake proof")

        try:
            shared = x25519_shared_secret(secrets.host_priv, client_pub)
        except CryptoError:
            session.status = "FAILED"
            raise

        transcript_hash = compute_transcript_hash(secrets.host_pub, client_pub, session.session_id)
        keys = derive_session_keys(shared, secrets.pairing_secret, transcript_hash)
        sas_code = compute_sas(keys.sas_key, transcript_hash)

        secrets.client_pub = client_pub
        secrets.derived_keys = keys
        secrets.sas_code = sas_code
        secrets.channel = SessionChannel.for_host(session.session_id, keys)
        session.client_device_name = device_name
        self.transition(session_id, "AWAITING_SAS")

        if self._on_sas_ready is not None:
            self._on_sas_ready(session.session_id, sas_code, device_name)

        return sas_code

    @staticmethod
    def _signal_approval_event(secrets: SessionSecrets) -> None:
        loop = secrets.event_loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(secrets.approval_event.set)
        else:
            secrets.approval_event.set()

    async def wait_for_approval(self, session_id: str, timeout: float = 120.0) -> bool:
        """Await host SAS approval or rejection safely across threads."""
        record = self._require_record(session_id)
        secrets = record.secrets
        if secrets.approved is not None:
            return bool(secrets.approved)

        loop = asyncio.get_running_loop()
        if secrets.event_loop is not loop:
            secrets.event_loop = loop
            secrets.approval_event = asyncio.Event()

        # Re-check after binding the loop/event to avoid missing a concurrent decision.
        if secrets.approved is not None:
            return bool(secrets.approved)

        try:
            await asyncio.wait_for(secrets.approval_event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            if record.session.status == "AWAITING_SAS":
                self.transition(session_id, "FAILED")
            if secrets.approved is None:
                secrets.approved = False
            return False
        return bool(secrets.approved)

    def approve_session(self, session_id: str) -> TransferSession:
        record = self._require_record(session_id)
        if record.session.status != "AWAITING_SAS":
            raise StateTransitionError(
                f"Cannot approve session {session_id} in state {record.session.status}"
            )
        record.secrets.approved = True
        self.transition(session_id, "AUTHENTICATED")
        self._signal_approval_event(record.secrets)
        return record.session

    def reject_session(self, session_id: str) -> TransferSession:
        record = self._require_record(session_id)
        if record.session.status != "AWAITING_SAS":
            raise StateTransitionError(
                f"Cannot reject session {session_id} in state {record.session.status}"
            )
        record.secrets.approved = False
        self.transition(session_id, "FAILED")
        self._signal_approval_event(record.secrets)
        return record.session

    def build_pairing_url(self, base_url: str, session_id: str) -> str:
        record = self._require_record(session_id)
        s_b64 = b64url_encode(record.secrets.pairing_secret)
        k_b64 = b64url_encode(record.secrets.host_pub)
        return f"{base_url.rstrip('/')}/#sid={session_id}&s={s_b64}&k={k_b64}"

    def record_incoming_text(self, session_id: str, text: str) -> None:
        record = self._require_record(session_id)
        inbox = record.secrets.text_inbox
        inbox.append({"text": text, "received_at": now().isoformat()})
        if len(inbox) > 50:
            del inbox[:-50]
        if self._on_text_received is not None:
            self._on_text_received(session_id, text)

    def get_text_inbox(self, session_id: str) -> list[dict[str, str]]:
        record = self._require_record(session_id)
        return list(record.secrets.text_inbox)

    def bind_outbound_queue(self, session_id: str) -> asyncio.Queue:
        record = self._require_record(session_id)
        loop = asyncio.get_running_loop()
        if record.secrets.outbound_queue is None or record.secrets.event_loop is not loop:
            record.secrets.event_loop = loop
            record.secrets.outbound_queue = asyncio.Queue()
        return record.secrets.outbound_queue

    def enqueue_outbound_text(self, session_id: str, text: str) -> None:
        record = self._require_record(session_id)
        if record.session.status not in ("AUTHENTICATED", "TRANSFERRING"):
            raise StateTransitionError(
                f"Cannot send text to session {session_id} in state {record.session.status}"
            )
        queue = record.secrets.outbound_queue
        if queue is None:
            raise StateTransitionError(f"Session {session_id} has no active encrypted channel")
        message = {"type": "TEXT_MESSAGE", "text": text}
        loop = record.secrets.event_loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(queue.put_nowait, message)
        else:
            queue.put_nowait(message)
