from pathlib import Path

from app.core.security import hasher
from app.database.pool import connect


def migrate():
    with connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(4101)")
        db.execute("CREATE TABLE IF NOT EXISTS migrations (name text PRIMARY KEY)")
        for file in sorted((Path(__file__).resolve().parents[2] / "migrations").glob("*.sql")):
            if not db.execute("SELECT 1 FROM migrations WHERE name=%s", (file.name,)).fetchone():
                db.execute(file.read_text(encoding="utf-8"))
                db.execute("INSERT INTO migrations VALUES (%s)", (file.name,))
        if not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            password = Path("/run/secrets/admin").read_text().strip()
            if len(password) < 16:
                raise ValueError("Invalid bootstrap password")
            project = db.execute(
                "INSERT INTO projects(name) VALUES ('Основной') RETURNING id"
            ).fetchone()
            db.execute(
                "INSERT INTO users(login,password_hash,project_id) VALUES ('admin',%s,%s)",
                (hasher.hash(password), project["id"]),
            )
