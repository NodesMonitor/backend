from fastapi.testclient import TestClient

from app.main import app


def test_private_sessions_and_password(accounts):
    a, b = accounts
    name = a.get("/api/me").json()["login"]
    other = TestClient(app, base_url="https://testserver", headers={"x-nm-request": "1"})
    login = {"login": name, "password": name}
    assert other.post("/api/login", json=login).is_success
    sessions = a.get("/api/sessions").json()
    assert len(sessions) == 2
    for session in sessions:
        assert set(session) == {"id", "created_at", "expires_at", "current"}
        url = f"/api/sessions/{session['id']}/close"
        assert b.post(url).status_code == 404
        assert a.post(url).status_code == (404 if session["current"] else 200)
    assert other.get("/api/me").status_code == 401
    assert other.post("/api/login", json=login).is_success
    new = name + "-updated"
    assert a.post("/api/password", json={"current": "wrong", "password": new}).status_code == 400
    assert a.post("/api/password", json={"current": name, "password": "short"}).status_code == 422
    old = a.cookies["__Host-nm"]
    assert a.post("/api/password", json={"current": name, "password": new}).is_success
    assert a.cookies["__Host-nm"] != old
    assert a.get("/api/me").is_success
    assert other.get("/api/me").status_code == 401
    assert other.post("/api/login", json=login).status_code == 401
    assert other.post("/api/login", json={"login": name, "password": new}).is_success
    assert a.post("/api/project", json={"name": "  "}).status_code == 400
    assert a.post("/api/project", json={"name": " North "}).is_success
    assert other.get("/api/me").json()["project"] == "North"
    assert b.get("/api/me").json()["project"] == "test"
