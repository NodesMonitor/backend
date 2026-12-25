from app.modules.nodes import access, installer


def test_key_rotation(accounts, monkeypatch, tmp_path):
    a, b = accounts
    script = tmp_path / "agent.sh"
    script.write_text("--rotate --remove --upgrade-apps --enable-updates")
    monkeypatch.setattr(installer, "SCRIPT", script)
    node, token = a.post("/api/nodes", json={"name": "Test"}).json()["token"].split(".")
    url = f"/api/nodes/{node}/"
    assert a.post(url + "rotate").status_code == 404
    old = access.redeem(node, token)
    assert b.post(url + "rotate").status_code == 404
    assert b.post(url + "uninstall").status_code == 404
    assert b.post(url + "enable-updates").status_code == 404
    assert "--enable-updates " + node in a.post(url + "enable-updates").json()["command"]
    assert b.post(url + "upgrade-apps").status_code == 404
    assert "--upgrade-apps " + node in a.post(url + "upgrade-apps").json()["command"]
    assert "--remove " + node in a.post(url + "uninstall").json()["command"]
    cancelled = a.post(url + "rotate").json()["token"].split(".")[1]
    assert b.post(url + "cancel-rotation").status_code == 404
    assert a.post(url + "cancel-rotation").is_success
    assert not access.redeem(node, cancelled)
    result = a.post(url + "rotate").json()
    assert "--rotate" in result["command"]
    token = result["token"].split(".")[1]
    replacement = access.redeem(node, token)
    assert not access.redeem(node, token)
    assert access.agent_authorized(node, old.key)
    assert access.agent_authorized(node, replacement.key)
    assert not access.agent_authorized(node, old.key)
    assert not a.get("/api/nodes").json()[0]["token_active"]
    assert a.post(url + "revoke").is_success
    assert not access.agent_authorized(node, replacement.key)


def test_reconnect_after_revocation(accounts, monkeypatch, tmp_path):
    a, b = accounts
    script = tmp_path / "agent.sh"
    script.write_text("--rotate")
    monkeypatch.setattr(installer, "SCRIPT", script)
    node, token = a.post("/api/nodes", json={"name": "Existing"}).json()["token"].split(".")
    url = f"/api/nodes/{node}/"
    old = access.redeem(node, token)
    assert a.post(url + "reconnect").status_code == 404
    assert access.agent_authorized(node, old.key)
    assert a.post(url + "revoke").is_success
    assert b.post(url + "reconnect").status_code == 404
    install = a.post(url + "token").json()
    assert "--rotate" not in install["command"]
    result = a.post(url + "reconnect").json()
    assert result["id"] == node and result["reconnect"]
    assert "--rotate" in result["command"] and "--rotate" in result["manual_command"]
    assert result["token"] not in result["manual_command"]
    assert not access.redeem(node, install["token"].split(".")[1])
    token = result["token"].split(".")[1]
    new = access.redeem(node, token)
    assert not access.redeem(node, token)
    assert not access.agent_authorized(node, old.key)
    assert access.agent_authorized(node, new.key)
    assert a.post(url + "reconnect").status_code == 404
