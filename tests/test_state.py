import threading
import time

import pytest

from nearwire.core.crypto import (
    CryptoError,
    b64url_encode,
    compute_handshake_proof,
    generate_x25519_keypair,
)
from nearwire.core.state import (
    SessionManager,
    StateTransitionError,
)


def test_valid_session_lifecycle():
    mgr = SessionManager()
    session, secrets = mgr.create_session()
    assert session.status == "PAIRING"

    _, client_pub = generate_x25519_keypair()
    proof = compute_handshake_proof(secrets.pairing_secret, client_pub)
    sas = mgr.complete_client_hello(session.session_id, client_pub, proof, "Pixel 9")
    assert len(sas) == 6 and sas.isdigit()
    assert mgr.get_session(session.session_id).status == "AWAITING_SAS"

    mgr.approve_session(session.session_id)
    assert mgr.get_session(session.session_id).status == "AUTHENTICATED"
    assert secrets.approved is True
    assert secrets.approval_event.is_set() is True

    mgr.transition(session.session_id, "TRANSFERRING")
    assert mgr.get_session(session.session_id).status == "TRANSFERRING"

    mgr.transition(session.session_id, "COMPLETED")
    assert mgr.get_session(session.session_id).status == "COMPLETED"


def test_illegal_transitions_blocked():
    mgr = SessionManager()
    session, _ = mgr.create_session()

    with pytest.raises(StateTransitionError):
        mgr.transition(session.session_id, "AUTHENTICATED")
    with pytest.raises(StateTransitionError):
        mgr.transition(session.session_id, "TRANSFERRING")

    mgr.transition(session.session_id, "FAILED")
    with pytest.raises(StateTransitionError):
        mgr.transition(session.session_id, "AUTHENTICATED")


def test_secrets_never_serialized_or_repr_leaked():
    mgr = SessionManager()
    session, secrets = mgr.create_session()
    _, client_pub = generate_x25519_keypair()
    proof = compute_handshake_proof(secrets.pairing_secret, client_pub)
    sas = mgr.complete_client_hello(session.session_id, client_pub, proof, "iPhone 16")

    serialized = session.model_dump_json()
    for forbidden in (
        "pairing_secret",
        "host_priv",
        "k_c2h",
        "k_h2c",
        "sas_key",
        "sas_code",
        b64url_encode(secrets.pairing_secret),
        b64url_encode(secrets.host_priv),
        b64url_encode(secrets.derived_keys.k_c2h),
        b64url_encode(secrets.derived_keys.k_h2c),
        secrets.pairing_secret.hex(),
        secrets.host_priv.hex(),
        secrets.derived_keys.k_c2h.hex(),
        secrets.derived_keys.k_h2c.hex(),
        sas,
    ):
        assert forbidden not in serialized

    rep = repr(secrets)
    assert sas not in rep
    assert secrets.pairing_secret.hex() not in rep
    assert secrets.host_priv.hex() not in rep
    assert "has_keys=True" in rep


def test_bad_proof_and_expired_session_fail_closed():
    mgr = SessionManager()
    session, _ = mgr.create_session()
    _, client_pub = generate_x25519_keypair()
    bad_proof = b"\x00" * 32

    with pytest.raises(CryptoError):
        mgr.complete_client_hello(session.session_id, client_pub, bad_proof, "Attacker")
    assert mgr.get_session(session.session_id).status == "FAILED"

    expired_session, expired_secrets = mgr.create_session(ttl_seconds=-1.0)
    assert mgr.is_expired(expired_session.session_id) is True
    good_proof = compute_handshake_proof(expired_secrets.pairing_secret, client_pub)
    with pytest.raises(CryptoError):
        mgr.complete_client_hello(expired_session.session_id, client_pub, good_proof, "Late Phone")
    assert mgr.get_session(expired_session.session_id).status == "FAILED"


def test_reject_session_and_pairing_url_fragment():
    callback_calls = []
    mgr = SessionManager(on_sas_ready=lambda sid, sas, name: callback_calls.append((sid, sas, name)))
    session, secrets = mgr.create_session()
    url = mgr.build_pairing_url("http://192.168.1.10:8000/", session.session_id)
    assert url.startswith(f"http://192.168.1.10:8000/#sid={session.session_id}&s=")
    assert f"&k={b64url_encode(secrets.host_pub)}" in url
    assert f"s={b64url_encode(secrets.pairing_secret)}" in url

    _, client_pub = generate_x25519_keypair()
    proof = compute_handshake_proof(secrets.pairing_secret, client_pub)
    sas = mgr.complete_client_hello(session.session_id, client_pub, proof, "Tablet")
    assert callback_calls == [(session.session_id, sas, "Tablet")]

    mgr.reject_session(session.session_id)
    assert mgr.get_session(session.session_id).status == "FAILED"
    assert secrets.approved is False
    assert secrets.approval_event.is_set() is True


@pytest.mark.asyncio
async def test_wait_for_approval_cross_thread_and_timeout():
    mgr = SessionManager()
    session, secrets = mgr.create_session()
    _, client_pub = generate_x25519_keypair()
    proof = compute_handshake_proof(secrets.pairing_secret, client_pub)
    mgr.complete_client_hello(session.session_id, client_pub, proof, "Phone")

    def approve_later():
        time.sleep(0.05)
        mgr.approve_session(session.session_id)

    t = threading.Thread(target=approve_later, daemon=True)
    t.start()
    approved = await mgr.wait_for_approval(session.session_id, timeout=2.0)
    t.join(timeout=1.0)
    assert approved is True
    assert mgr.get_session(session.session_id).status == "AUTHENTICATED"

    # Timeout path fails closed
    s2, sec2 = mgr.create_session()
    _, cpub2 = generate_x25519_keypair()
    mgr.complete_client_hello(s2.session_id, cpub2, compute_handshake_proof(sec2.pairing_secret, cpub2), "Slow")
    timed_out = await mgr.wait_for_approval(s2.session_id, timeout=0.05)
    assert timed_out is False
    assert mgr.get_session(s2.session_id).status == "FAILED"
    assert sec2.approved is False
