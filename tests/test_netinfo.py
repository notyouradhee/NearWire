from unittest.mock import MagicMock, patch

from nearwire.cli import main, prompt_sas_approval
from nearwire.core.crypto import compute_handshake_proof, generate_x25519_keypair
from nearwire.core.netinfo import get_lan_ip, is_rfc1918
from nearwire.core.state import SessionManager


def test_is_rfc1918():
    assert is_rfc1918("192.168.1.42") is True
    assert is_rfc1918("10.0.0.5") is True
    assert is_rfc1918("172.16.5.1") is True
    assert is_rfc1918("172.31.255.254") is True
    assert is_rfc1918("172.32.0.1") is False
    assert is_rfc1918("127.0.0.1") is False
    assert is_rfc1918("0.0.0.0") is False
    assert is_rfc1918("8.8.8.8") is False
    assert is_rfc1918("169.254.1.1") is False


def test_get_lan_ip_returns_valid_or_none():
    ip = get_lan_ip()
    if ip is not None:
        assert is_rfc1918(ip) is True
        assert ip != "0.0.0.0"


def test_get_lan_ip_mocked():
    mock_sock = MagicMock()
    mock_sock.__enter__.return_value.getsockname.return_value = ("192.168.1.99", 54321)
    with patch("socket.socket", return_value=mock_sock):
        assert get_lan_ip() == "192.168.1.99"


def test_cli_rejects_wildcard_bind():
    rc = main(["start", "--host", "0.0.0.0"])
    assert rc == 1


def test_cli_starts_with_valid_rfc1918_and_pairing_fragment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with patch("uvicorn.run") as mock_run, patch("nearwire.cli.print_qr_code") as mock_qr:
        rc = main(["start", "--host", "192.168.1.50", "--port", "8123"])
        assert rc == 0
        mock_run.assert_called_once()
        mock_qr.assert_called_once()

        qr_url = mock_qr.call_args.args[0]
        assert qr_url.startswith("http://192.168.1.50:8123/#sid=")
        assert "&s=" in qr_url and "&k=" in qr_url

        started_app = mock_run.call_args.args[0]
        mgr = started_app.state.session_manager
        sid = qr_url.split("#sid=")[1].split("&")[0]
        assert mgr.get_session(sid).status == "PAIRING"
        # Default --dest is ./nearwire_received (D-03-01)
        expected_dest = (tmp_path / "nearwire_received").resolve()
        assert started_app.state.upload_dir == str(expected_dest)
        assert expected_dest.is_dir()
        assert "192.168.1.50:8123" in started_app.state.allowed_hosts

    # Custom --dest and limit flags
    custom_dest = tmp_path / "custom_drops"
    with patch("uvicorn.run") as mock_run, patch("nearwire.cli.print_qr_code"):
        rc = main(
            [
                "start",
                "--host",
                "192.168.1.50",
                "--port",
                "8124",
                "--dest",
                str(custom_dest),
                "--max-file-gb",
                "2",
                "--mobile-warn-mb",
                "250",
            ]
        )
        assert rc == 0
        started_app = mock_run.call_args.args[0]
        assert started_app.state.upload_dir == str(custom_dest.resolve())
        assert custom_dest.is_dir()
        assert started_app.state.limits.max_file_size_bytes == 2 * 1024 * 1024 * 1024
        assert started_app.state.limits.mobile_receive_warn_bytes == 250 * 1024 * 1024


def test_prompt_sas_approval_decisions():
    def _setup():
        mgr = SessionManager()
        session, secrets = mgr.create_session()
        _, cpub = generate_x25519_keypair()
        sas = mgr.complete_client_hello(
            session.session_id,
            cpub,
            compute_handshake_proof(secrets.pairing_secret, cpub),
            "Pixel",
        )
        return mgr, session.session_id, sas

    mgr1, sid1, sas1 = _setup()
    prompt_sas_approval(mgr1, sid1, sas1, "Pixel", input_fn=lambda _: "y")
    assert mgr1.get_session(sid1).status == "AUTHENTICATED"

    mgr2, sid2, sas2 = _setup()
    prompt_sas_approval(mgr2, sid2, sas2, "Pixel", input_fn=lambda _: "n")
    assert mgr2.get_session(sid2).status == "FAILED"

    def _raise_eof(_):
        raise EOFError

    mgr3, sid3, sas3 = _setup()
    prompt_sas_approval(mgr3, sid3, sas3, "Pixel", input_fn=_raise_eof)
    assert mgr3.get_session(sid3).status == "FAILED"
