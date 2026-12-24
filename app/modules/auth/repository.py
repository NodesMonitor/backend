def current_user(db, session_digest):
    return db.execute(
        """
        SELECT u.id AS user_id, u.login, u.project_id, p.name AS project
        FROM sessions s JOIN users u ON u.id=s.user_id JOIN projects p ON p.id=u.project_id
        WHERE s.digest=%s AND s.expires_at>now()
        """,
        (session_digest,),
    ).fetchone()


def account(db, login):
    return db.execute("SELECT * FROM users WHERE login=%s", (login,)).fetchone()


def expire_sessions(db):
    db.execute("DELETE FROM sessions WHERE expires_at<=now()")


def start_session(db, session_digest, user):
    db.execute(
        "INSERT INTO sessions VALUES (%s,%s,now()+interval '12 hours')",
        (session_digest, user),
    )


def end_session(db, session_digest):
    db.execute("DELETE FROM sessions WHERE digest=%s", (session_digest,))
