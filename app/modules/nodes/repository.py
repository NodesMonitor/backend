def issue_token(db, token_digest, node, project, rotate=False):
    return db.execute(
        """
        UPDATE nodes SET token_digest=%s, token_expires=now()+interval '15 minutes', pending_key=NULL
        WHERE id=%s AND project_id=%s AND (key_digest IS NOT NULL)=%s
        RETURNING id, name, token_expires
        """,
        (token_digest, node, project, rotate),
    ).fetchone()


def list_nodes(db, user, project):
    return db.execute(
        """
        SELECT n.id, name, coalesce(group_name,'') AS group_name, country, provider,
               host(ip) AS ip, n.tcp_target, n.enrolled_at, p.node_id IS NOT NULL AS pinned,
               t.peer AS tcp_peer, n.tcp_extra, n.tcp_interval, n.tcp_timeout, n.tcp_failures,
               coalesce(token_expires>now(),false) AS token_active
        FROM nodes n JOIN tcp_nodes t USING(id) LEFT JOIN pins p ON p.node_id=n.id AND p.user_id=%s
        WHERE project_id=%s ORDER BY created_at DESC
        """,
        (user, project),
    ).fetchall()


def insert_node(db, project, data):
    return db.execute(
        """
        INSERT INTO nodes(project_id,name,group_name,country,provider,tcp_target,ip)
        VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id
        """,
        (
            project,
            data.name,
            data.group_name or None,
            data.country,
            data.provider,
            data.tcp_target,
            data.ip,
        ),
    ).fetchone()


def update_node(db, node, project, data, change_target):
    return db.execute(
        """
        UPDATE nodes SET name=%s,group_name=%s,country=%s,provider=%s,ip=%s,
                         tcp_extra=CASE WHEN %s AND tcp_target<>%s THEN '{}' ELSE tcp_extra END,
                         tcp_target=CASE WHEN %s THEN %s ELSE tcp_target END
        WHERE id=%s AND project_id=%s RETURNING id
        """,
        (
            data.name,
            data.group_name or None,
            data.country,
            data.provider,
            data.ip,
            change_target,
            data.tcp_target,
            change_target,
            data.tcp_target,
            node,
            project,
        ),
    ).fetchone()


def lock_node(db, node, project):
    return db.execute(
        "SELECT 1 FROM nodes WHERE id=%s AND project_id=%s FOR KEY SHARE",
        (node, project),
    ).fetchone()


def pin(db, user, node):
    db.execute(
        "INSERT INTO pins VALUES (%s,%s) ON CONFLICT DO NOTHING",
        (user, node),
    )


def unpin(db, user, node):
    db.execute(
        "DELETE FROM pins WHERE user_id=%s AND node_id=%s",
        (user, node),
    )


def delete(db, node, project):
    return db.execute(
        "DELETE FROM nodes WHERE id=%s AND project_id=%s RETURNING id",
        (node, project),
    ).fetchone()


def revoke(db, node, project, token_only):
    return db.execute(
        """
        UPDATE nodes SET key_digest=NULL,pending_key=NULL, token_digest=NULL, token_expires=NULL, enrolled_at=NULL,
                         tcp_peer=NULL, tcp_seen=NULL, tcp_target='', tcp_extra='{}'
        WHERE id=%s AND project_id=%s AND (NOT %s OR key_digest IS NULL)
        RETURNING id
        """,
        (node, project, token_only),
    ).fetchone()


def remove_device(db, node):
    db.execute("DELETE FROM update_devices WHERE node_id=%s", (node,))


def cancel_updates(db, node):
    db.execute(
        """
        UPDATE update_jobs SET stage='failed', reason='revoked',
                             finished_at=now(),changed_at=now() WHERE node_id=%s AND finished_at IS NULL
        """,
        (node,),
    )


def redeem(db, key_digest, node, token_digest):
    return db.execute(
        """
        UPDATE nodes SET token_digest=NULL,
          token_expires=CASE WHEN key_digest IS NOT NULL THEN now()+interval '15 minutes' END,
          enrolled_at=coalesce(enrolled_at,now()),
          pending_key=CASE WHEN key_digest IS NOT NULL THEN %s::bytea END,
          key_digest=coalesce(key_digest,%s)
        WHERE id=%s AND token_digest=%s AND token_expires>clock_timestamp()
        RETURNING id
        """,
        (key_digest, key_digest, node, token_digest),
    ).fetchone()


def node_ids(db, project):
    return db.execute("SELECT id FROM nodes WHERE project_id=%s", (project,)).fetchall()


def agent_authorized(db, node, key_digest):
    row = db.execute(
        "SELECT key_digest=%s AS active FROM nodes WHERE id=%s AND (key_digest=%s OR pending_key=%s)",
        (key_digest, node, key_digest, key_digest),
    ).fetchone()
    if not row or row["active"]:
        return row
    return db.execute(
        """UPDATE nodes SET key_digest=%s,pending_key=NULL,token_expires=NULL
           WHERE id=%s AND pending_key=%s AND token_expires>clock_timestamp() RETURNING id""",
        (key_digest, node, key_digest),
    ).fetchone()


def cancel_rotation(db, node, project):
    return db.execute(
        """UPDATE nodes SET pending_key=NULL,token_digest=NULL,token_expires=NULL
        WHERE id=%s AND project_id=%s AND key_digest IS NOT NULL
        AND token_expires IS NOT NULL RETURNING id""",
        (node, project),
    ).fetchone()


def user_authorized(db, node, project):
    return db.execute(
        "SELECT 1 FROM nodes WHERE id=%s AND project_id=%s",
        (node, project),
    ).fetchone()
