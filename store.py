from hashlib import sha256
from pathlib import Path

import psycopg
from argon2 import PasswordHasher
from psycopg.rows import dict_row

hasher = PasswordHasher()


def digest(value: str) -> bytes:
    return sha256(value.encode()).digest()


def connect():
    return psycopg.connect(host="db", dbname="nodemonitor", user="backend",
                           password=Path("/run/secrets/backend").read_text().strip(),
                           connect_timeout=3, row_factory=dict_row)


def migrate():
    with connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(4101)")
        db.execute("CREATE TABLE IF NOT EXISTS migrations (name text PRIMARY KEY)")
        for file in sorted(Path("migrations").glob("*.sql")):
            if not db.execute("SELECT 1 FROM migrations WHERE name=%s", (file.name,)).fetchone():
                db.execute(file.read_text(encoding="utf-8"))
                db.execute("INSERT INTO migrations VALUES (%s)", (file.name,))
        if not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            password = Path("/run/secrets/admin").read_text().strip()
            if len(password) < 16:
                raise ValueError("Invalid bootstrap password")
            project = db.execute("INSERT INTO projects(name) VALUES ('Основной') RETURNING id").fetchone()
            db.execute("INSERT INTO users(login,password_hash,project_id) VALUES ('admin',%s,%s)",
                       (hasher.hash(password), project["id"]))


def current_user(db, session):
    return db.execute("""
        SELECT u.id AS user_id, u.login, u.project_id, p.name AS project
        FROM sessions s JOIN users u ON u.id=s.user_id JOIN projects p ON p.id=u.project_id
        WHERE s.digest=%s AND s.expires_at>now()
    """, (digest(session),)).fetchone()
