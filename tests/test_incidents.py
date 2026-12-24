"""Запускать только с отдельной тестовой базой."""

from uuid import uuid4

from app.database.pool import connect
from app.integrations.access import redeem
from app.modules.incidents.schemas import Transition
from app.modules.incidents.service import persist


def test_incident_replay_and_scope(accounts):
    a, b = accounts
    node = a.post("/api/nodes", json={"name": "Node"}).json()["id"]
    opened = Transition(
        event_id=uuid4(),
        incident_id=uuid4(),
        node_id=node,
        source="heartbeat",
        target="",
        action="open",
        effective="2026-01-01T10:00:30Z",
        detected="2026-01-01T10:01:30Z",
    )
    closed = Transition(
        **{
            **opened.model_dump(),
            "event_id": uuid4(),
            "action": "recovered",
            "effective": "2026-01-01T10:02:00Z",
            "detected": "2026-01-01T10:02:02Z",
        }
    )
    persist(opened)
    persist(opened)
    assert len(a.get("/api/incidents?active=true").json()) == 1
    assert a.get("/api/incidents/active-count").json() == {"total": 1}
    assert b.get("/api/incidents/active-count").json() == {"total": 0}
    assert b.get("/api/incidents").json() == []
    persist(closed)
    persist(opened)
    persist(closed)
    assert a.get("/api/incidents?active=true").json() == []
    assert a.get("/api/incidents/active-count").json() == {"total": 0}
    rows = a.get("/api/incidents").json()
    assert len(rows) == 1 and rows[0]["resolution"] == "recovered"
    assert rows[0]["started_at"] != rows[0]["detected_at"]


def test_project_rules_and_mounts(accounts):
    a, b = accounts
    rule = {"threshold": 84, "hold_minutes": 0, "enabled": True}
    for bad in [
        {"threshold": 0},
        {"threshold": 100},
        {"hold_minutes": -1},
        {"hold_minutes": 1441},
        {"enabled": "true"},
        {"project_id": str(uuid4())},
    ]:
        assert a.post("/api/rules/disk", json={**rule, **bad}).status_code == 422
    assert a.post("/api/rules/tcp", json=rule).status_code == 422
    assert a.post("/api/rules/disk", json=rule).json() == rule
    assert a.get("/api/rules").json()["disk"] == rule
    assert not b.get("/api/rules").json()["disk"]["enabled"]
    node, token = a.post("/api/nodes", json={"name": "Node"}).json()["token"].split(".")
    with connect() as db:
        assert redeem(db, node, token)
        settings = db.execute(
            "SELECT * FROM backend.enabled_rules() WHERE node_id=%s", (node,)
        ).fetchall()
        assert len(settings) == 1 and settings[0]["threshold"] == 84
        assert not db.execute(
            "SELECT has_table_privilege('monitoring','backend.alert_rules','SELECT') AS ok"
        ).fetchone()["ok"]
    for mount in ["/", "/var"]:
        persist(
            Transition(
                event_id=uuid4(),
                incident_id=uuid4(),
                node_id=node,
                source="disk",
                target=mount,
                reading=91.4,
                threshold=84,
                hold_minutes=0,
                action="open",
                effective="2026-01-01T10:00:30Z",
                detected="2026-01-01T10:00:30Z",
            )
        )
    assert {r["target"] for r in a.get("/api/incidents").json()} == {"/", "/var"}
    assert b.get("/api/incidents").json() == []
