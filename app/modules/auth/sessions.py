from app.core.security import digest


def current_user(db, session):
    return db.execute(
        """
        SELECT u.id AS user_id, u.login, u.project_id, p.name AS project
        FROM sessions s JOIN users u ON u.id=s.user_id JOIN projects p ON p.id=u.project_id
        WHERE s.digest=%s AND s.expires_at>now()
    """,
        (digest(session),),
    ).fetchone()
