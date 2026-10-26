from unittest.mock import patch, MagicMock
from backend.core.netinfo import is_rfc1918, get_lan_ip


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
    from backend.cli import main
    rc = main(["--host", "0.0.0.0"])
    assert rc == 1


def test_cli_starts_with_valid_rfc1918(capsys):
    from backend.cli import main
    with patch("uvicorn.run") as mock_run:
        rc = main(["--host", "192.168.1.50", "--port", "8123"])
        assert rc == 0
        mock_run.assert_called_once()
        out = capsys.readouterr().out
        assert "http://192.168.1.50:8123/" in out

