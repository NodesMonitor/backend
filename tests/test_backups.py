from unittest.mock import patch

from app.modules.auth.router import user
from app.modules.backups import service


def test_backup_access(accounts, monkeypatch, tmp_path):
    a, b = accounts
    url = "/api/backups"
    with patch("app.modules.backups.service.socket") as socket:
        assert not a.get(url).json()["enabled"]
        assert b.post(url, json=dict(action="cleanup", confirmed=True)).status_code == 403
        socket.assert_not_called()
    monkeypatch.setitem(a.app.dependency_overrides, user, lambda: {"login": "admin"})
    for data in (
        {"action": "verify", "id": "../other"},
        {"action": "create"},
        {"action": "cleanup", "confirmed": "true"},
        {"action": "cleanup", "confirmed": True, "id": "abcdef123456"},
        {"action": "shell", "confirmed": True},
    ):
        assert a.post(url, json=data).status_code == 422
    monkeypatch.setattr(service, "SOCKET", str(tmp_path / "missing"))
    assert a.get(url).status_code == 503
    with patch("app.modules.backups.service.socket") as socket:
        client = socket.return_value.__enter__.return_value
        client.makefile.return_value.__enter__.return_value.readline.return_value = b'{"ok":true}\n'
        assert a.post(url, json=dict(action="verify", id="abcdef123456")).status_code == 202
        assert b"abcdef123456" in client.sendall.call_args.args[0]
