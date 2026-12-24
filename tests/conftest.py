"""Запускать только с отдельной тестовой базой."""

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.security import hasher
from app.database.migrations import migrate
from app.database.pool import connect, database
from app.main import app


@pytest.fixture(scope="session")
def db_pool():
    with database() as pool:
        migrate()
        yield pool


@pytest.fixture
def accounts(db_pool, monkeypatch):
    monkeypatch.setenv("AGENT_ENDPOINT", "agent.test:443")
    projects, clients = [], []
    try:
        for i in range(2):
            name = str(uuid4())
            with connect() as db:
                project = db.execute(
                    "INSERT INTO projects(name) VALUES ('test') RETURNING id"
                ).fetchone()["id"]
                projects.append(project)
                db.execute(
                    "INSERT INTO users(login,password_hash,project_id) VALUES (%s,%s,%s)",
                    (name, hasher.hash(name), project),
                )
            client = TestClient(app, base_url="https://testserver", headers={"x-nm-request": "1"})
            assert client.get("/api/nodes").status_code == 401
            assert (
                client.post("/api/login", json={"login": name, "password": name}).status_code == 200
            )
            clients.append(client)
        yield clients
    finally:
        with connect() as db:
            db.execute("DELETE FROM nodes WHERE project_id=ANY(%s)", (projects,))
            db.execute("DELETE FROM users WHERE project_id=ANY(%s)", (projects,))
            db.execute("DELETE FROM projects WHERE id=ANY(%s)", (projects,))
