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
    return db.execute("SELECT * FROM users WHERE login=%s FOR UPDATE", (login,)).fetchone()


def expire_sessions(db):
    db.execute("DELETE FROM sessions WHERE expires_at<=now()")


def start_session(db, session_digest, user):
    db.execute(
        "INSERT INTO sessions (digest,user_id,expires_at) VALUES (%s,%s,now()+interval '12 hours')",
        (session_digest, user),
    )


def end_session(db, session_digest):
    db.execute("DELETE FROM sessions WHERE digest=%s", (session_digest,))


def list_sessions(db, user, current):
    return db.execute(
        """SELECT id, expires_at-interval '12 hours' AS created_at, expires_at,
                  digest=%s AS current
           FROM sessions WHERE user_id=%s AND expires_at>now() ORDER BY expires_at DESC""",
        (current, user),
    ).fetchall()


def close_other(db, user, current, session):
    return db.execute(
        "DELETE FROM sessions WHERE user_id=%s AND digest<>%s AND id=%s RETURNING id",
        (user, current, session),
    ).fetchone()


def replace_password(db, user, hashed):
    db.execute("UPDATE users SET password_hash=%s WHERE id=%s", (hashed, user))
    db.execute("DELETE FROM sessions WHERE user_id=%s", (user,))


def rename(db, project, name):
    db.execute("UPDATE projects SET name=%s WHERE id=%s", (name, project))
