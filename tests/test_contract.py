from fastapi.testclient import TestClient

from app.main import app

# Compatibility with the standalone frontend. More routes may be added.
GET = """
/ready /api/me /api/nodes /api/groups /api/incidents/active-count /api/incidents
/api/rules /api/notifications /api/notifications/history /api/updates
"""
POST = """
/api/login /api/logout /api/nodes/{node}/tcp /api/nodes/{node}/edit
/api/nodes/{node}/pin /api/nodes/{node}/delete /api/nodes/{node}/token
/api/nodes/{node}/revoke /api/groups/{group}/edit /api/groups/{group}/delete
/api/rules/{source} /api/notifications /api/notifications/remove
"""


def test_route_contract():
    paths = app.openapi()["paths"]
    for method, code, urls in (
        ("get", "200", GET),
        ("post", "200", POST),
        ("post", "201", "/api/nodes /api/groups /api/updates/{node}"),
        ("post", "202", "/api/notifications/test"),
    ):
        for path in urls.split():
            assert code in paths[path][method]["responses"], path


def test_session_and_node_contract(accounts):
    a, _ = accounts
    assert TestClient(app).post("/api/logout").status_code == 403
    assert a.get("/api/me").headers["cache-control"] == "no-store"
    assert a.post("/api/nodes", json={"name": "contract"}).status_code == 201
    (node,) = a.get("/api/nodes").json()
    assert set(node) == {
        "id",
        "name",
        "country",
        "provider",
        "ip",
        "group_name",
        "enrolled_at",
        "pinned",
        "token_active",
        "tcp_peer",
        "tcp_target",
        "tcp_extra",
        "tcp_interval",
        "tcp_timeout",
        "tcp_failures",
        "tcp_paused",
    }
    assert a.post("/api/logout").status_code == 200
    assert a.get("/api/me").status_code == 401
