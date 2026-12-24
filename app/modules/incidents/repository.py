def claim_event(db, event_id):
    return db.execute(
        """
        INSERT INTO processed_events(event_id) VALUES (%s)
        ON CONFLICT DO NOTHING RETURNING event_id
        """,
        (event_id,),
    ).fetchone()


def get_node(db, node):
    return db.execute(
        "SELECT name,project_id FROM nodes WHERE id=%s FOR KEY SHARE", (node,)
    ).fetchone()


def open_incident(db, event):
    db.execute(
        """
        INSERT INTO incidents(id,node_id,source,target,started_at,detected_at,
                              reading,threshold,hold_minutes)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """,
        (
            event.incident_id,
            event.node_id,
            event.source,
            event.target,
            event.effective,
            event.detected,
            event.reading,
            event.threshold,
            event.hold_minutes,
        ),
    )


def close_incident(db, event):
    return db.execute(
        """
        UPDATE incidents SET ended_at=%s,resolution=%s
        WHERE id=%s AND node_id=%s AND source=%s AND ended_at IS NULL
        """,
        (event.effective, event.action, event.incident_id, event.node_id, event.source),
    ).rowcount


def active_count(db, project):
    return db.execute(
        """
        SELECT count(*) AS total FROM incidents i JOIN nodes n ON n.id=i.node_id
        WHERE n.project_id=%s AND i.ended_at IS NULL
        """,
        (project,),
    ).fetchone()


def list_incidents(db, project, active, limit, offset):
    return db.execute(
        """
        SELECT i.*,n.name FROM incidents i JOIN nodes n ON n.id=i.node_id
        WHERE n.project_id=%s AND (NOT %s OR i.ended_at IS NULL)
        ORDER BY (i.ended_at IS NULL) DESC,coalesce(i.ended_at,i.detected_at) DESC,i.id
        LIMIT %s OFFSET %s
        """,
        (project, active, limit, offset),
    ).fetchall()
