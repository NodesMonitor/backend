def lock_settings(db, node, project):
    return db.execute(
        """
        SELECT t.peer FROM nodes n JOIN tcp_nodes t USING(id)
        WHERE n.id=%s AND n.project_id=%s FOR UPDATE OF n
        """,
        (node, project),
    ).fetchone()


def save_checks(db, node, targets, data):
    db.execute(
        """
        UPDATE nodes SET tcp_target=%s, tcp_extra=%s, tcp_interval=%s,
                         tcp_timeout=%s, tcp_failures=%s WHERE id=%s
        """,
        (
            targets[0] if targets else "",
            targets[1:],
            data.interval,
            data.timeout,
            data.failures,
            node,
        ),
    )
