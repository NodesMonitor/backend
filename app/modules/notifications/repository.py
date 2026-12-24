def enqueue(db, event_id, action, message, project):
    db.execute(
        """
        INSERT INTO deliveries(project_id,revision,event_id,kind,message)
        SELECT project_id,revision,%s,%s,%s FROM telegram_channels
        WHERE project_id=%s AND enabled FOR SHARE
        """,
        (event_id, action, message, project),
    )


def settings(db, project):
    return db.execute(
        """
        SELECT enabled,chat_id FROM telegram_channels WHERE project_id=%s
        """,
        (project,),
    ).fetchone()


def lock_channel(db, project):
    return db.execute(
        """
        SELECT * FROM telegram_channels WHERE project_id=%s FOR UPDATE
        """,
        (project,),
    ).fetchone()


def save_channel(db, project, chat, secret, enabled):
    db.execute(
        """
        INSERT INTO telegram_channels(project_id,chat_id,secret,enabled)
        VALUES (%s,%s,%s,%s) ON CONFLICT(project_id) DO UPDATE SET
        chat_id=excluded.chat_id,secret=excluded.secret,enabled=excluded.enabled,
        revision=excluded.revision
        """,
        (project, chat, secret, enabled),
    )


def remove(db, project):
    db.execute("DELETE FROM telegram_channels WHERE project_id=%s", (project,))


def request_test(db, project):
    return db.execute(
        """
        UPDATE telegram_channels SET tested_at=now() WHERE project_id=%s AND enabled
        AND (tested_at IS NULL OR tested_at<=now()-interval '30 seconds')
        RETURNING project_id,revision
        """,
        (project,),
    ).fetchone()


def enqueue_test(db, project, revision):
    return db.execute(
        """
        INSERT INTO deliveries(project_id,revision,kind,message)
        VALUES (%s,%s,'test','NodeMonitor · Проверка доставки уведомлений') RETURNING id
        """,
        (project, revision),
    ).fetchone()


def history(db, project, offset):
    return db.execute(
        """
        SELECT id,kind,message,state,attempts,created_at,next_at,sent_at,error
        FROM deliveries WHERE project_id=%s ORDER BY id DESC LIMIT 25 OFFSET %s
        """,
        (project, offset),
    ).fetchall()


def cancel(db, project):
    db.execute(
        """
        UPDATE deliveries SET state='cancelled',next_at=NULL,error=NULL
        WHERE project_id=%s AND state='pending'
        """,
        (project,),
    )
