def lock_enrollment(db, node, key_digest):
    return db.execute(
        """
        SELECT 1 FROM nodes WHERE id=%s AND key_digest=%s
                                AND enrolled_at IS NOT NULL FOR UPDATE
        """,
        (node, key_digest),
    ).fetchone()


def record_device(db, node, arch, agent, helper):
    db.execute(
        """
        INSERT INTO update_devices VALUES (%s,%s,%s,%s,now())
        ON CONFLICT(node_id) DO UPDATE SET arch=excluded.arch,agent=excluded.agent,
            helper=excluded.helper,seen_at=excluded.seen_at
        """,
        (node, arch, agent, helper),
    )


def lock_job(db, node):
    return db.execute(
        "SELECT * FROM update_jobs WHERE node_id=%s AND finished_at IS NULL FOR UPDATE", (node,)
    ).fetchone()


def mark_delivered(db, job):
    db.execute("UPDATE update_jobs SET stage='delivered',changed_at=now() WHERE id=%s", (job,))


def finish(db, stage, reason, rolled_back, installed, job):
    db.execute(
        """
        UPDATE update_jobs SET stage=%s,reason=%s,rolled_back=%s,installed=%s,
            changed_at=now(),finished_at=now() WHERE id=%s
        """,
        (stage, reason, rolled_back, installed, job),
    )


def advance(db, stage, job):
    db.execute(
        "UPDATE update_jobs SET stage=%s,changed_at=now() WHERE id=%s",
        (stage, job),
    )


def devices(db, project):
    return db.execute(
        """
        SELECT d.* FROM update_devices d JOIN nodes n ON n.id=d.node_id
        WHERE n.project_id=%s AND n.enrolled_at IS NOT NULL
        """,
        (project,),
    ).fetchall()


def jobs(db, project):
    return db.execute(
        """
        SELECT j.* FROM update_jobs j JOIN nodes n ON n.id=j.node_id
        WHERE n.project_id=%s ORDER BY (j.finished_at IS NULL) DESC,j.created_at DESC
        """,
        (project,),
    ).fetchall()


def audit(db, project):
    return db.execute(
        """
        SELECT * FROM update_audit WHERE project_id=%s ORDER BY seq DESC LIMIT 100
        """,
        (project,),
    ).fetchall()


def lock_device(db, project, node):
    return db.execute(
        """
        SELECT d.* FROM nodes n JOIN update_devices d ON d.node_id=n.id
        WHERE n.project_id=%s AND n.id=%s AND n.enrolled_at IS NOT NULL
        AND d.seen_at>=n.enrolled_at AND d.seen_at>now()-interval '45 seconds'
        FOR UPDATE OF n
        """,
        (project, node),
    ).fetchone()


def active_job(db, node):
    return db.execute(
        "SELECT 1 FROM update_jobs WHERE node_id=%s AND finished_at IS NULL", (node,)
    ).fetchone()


def create_job(db, node, component, version, current, login, *, follow_agent=False):
    return db.execute(
        """
        INSERT INTO update_jobs(node_id,component,version,previous,initiator,follow_agent)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING *
        """,
        (node, component, version, current, login, follow_agent),
    ).fetchone()
