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
        SELECT enabled,chat_id,message_thread_id FROM telegram_channels WHERE project_id=%s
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


def save_channel(db, project, chat, thread, secret, enabled):
    db.execute(
        """
        INSERT INTO telegram_channels(project_id,chat_id,message_thread_id,secret,enabled)
        VALUES (%s,%s,%s,%s,%s) ON CONFLICT(project_id) DO UPDATE SET
        chat_id=excluded.chat_id,secret=excluded.secret,enabled=excluded.enabled,
        message_thread_id=excluded.message_thread_id,revision=excluded.revision
        """,
        (project, chat, thread, secret, enabled),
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


def claim_delivery(db):
    # Reserve the oldest pending message per project. If the worker exits, the
    # row becomes eligible again. next_at also fences a late completion.
    return db.execute("""
        WITH candidate AS (
            SELECT d.id,c.chat_id,c.message_thread_id,c.secret
            FROM deliveries d JOIN telegram_channels c USING(project_id,revision)
            WHERE d.state='pending' AND d.next_at<=now() AND c.enabled AND NOT EXISTS (
                SELECT 1 FROM deliveries p WHERE p.project_id=d.project_id
                AND p.state='pending' AND p.id<d.id
            ) ORDER BY d.next_at,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
        )
        UPDATE deliveries d SET next_at=clock_timestamp()+interval '60 seconds'
        FROM candidate c WHERE d.id=c.id
        RETURNING d.id,d.project_id,d.attempts,d.message,d.next_at,c.chat_id,c.message_thread_id,c.secret
    """).fetchone()


def complete_delivery(db, item, state, error, delay):
    return db.execute(
        """
        UPDATE deliveries SET state=%s,attempts=attempts+1,error=%s,
            next_at=CASE WHEN %s THEN clock_timestamp()+make_interval(secs=>%s) END,
            sent_at=CASE WHEN %s THEN clock_timestamp() END
        WHERE id=%s AND state='pending' AND next_at=%s
    """,
        (state, error, state == "pending", delay, state == "sent", item["id"], item["next_at"]),
    ).rowcount
