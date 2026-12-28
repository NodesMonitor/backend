from psycopg.types.json import Jsonb


def defaults(db, project):
    return db.execute(
        "SELECT settings,cloudflare,base_domain FROM application_defaults WHERE project_id=%s",
        (project,),
    ).fetchone()


def save(db, project, settings, token, clear, base_domain):
    db.execute(
        """INSERT INTO application_defaults(project_id,settings,cloudflare,base_domain)
    VALUES(%s,%s,%s,coalesce(%s,''))
    ON CONFLICT(project_id) DO UPDATE SET settings=excluded.settings,
    base_domain=coalesce(%s,application_defaults.base_domain),
    cloudflare=CASE WHEN %s THEN NULL ELSE coalesce(excluded.cloudflare,application_defaults.cloudflare) END""",
        (project, Jsonb(settings), token, base_domain, base_domain, clear),
    )


# A failed preflight must not obscure the last actual site installation.
RETRY = """(SELECT CASE WHEN j.stage='failed' AND j.progress->'completed' ? 'rollback'
                        AND j.reason <> 'rollback_failed' THEN j.id END
    FROM application_jobs j WHERE j.node_id=d.node_id AND j.operation='install'
      AND (j.stage='succeeded' OR j.progress->'completed' ? 'rollback' OR j.reason='rollback_failed')
    ORDER BY j.created_at DESC LIMIT 1)"""


def devices(db, project):
    return db.execute(
        f"""SELECT d.*,CASE WHEN d.installed THEN {RETRY} END AS retry_id,
    CASE WHEN d.installed THEN (
      SELECT CASE WHEN j.operation='install' THEN
        (j.settings->'settings') || jsonb_build_object('domain',j.settings->>'domain')
        ELSE j.settings->'website' END
      FROM application_jobs j WHERE j.node_id=d.node_id AND j.stage='succeeded'
        AND (j.operation='install' OR (j.operation='host_apply' AND j.settings ? 'website'))
      ORDER BY j.created_at DESC LIMIT 1
    ) END AS website
    FROM application_devices d JOIN nodes n ON n.id=d.node_id
    WHERE n.project_id=%s AND n.enrolled_at IS NOT NULL""",
        (project,),
    ).fetchall()


def record(db, node, installed, package):
    db.execute(
        """INSERT INTO application_devices(node_id,seen_at,installed,package_id) VALUES(%s,now(),%s,%s) ON CONFLICT(node_id)
    DO UPDATE SET seen_at=now(),installed=excluded.installed,package_id=excluded.package_id""",
        (node, installed, package),
    )


def lock_device(db, node, project):
    return db.execute(
        f"""SELECT d.installed,d.package_id,CASE WHEN d.installed THEN {RETRY} END AS retry_id FROM nodes n JOIN application_devices d ON d.node_id=n.id
    WHERE n.id=%s AND n.project_id=%s AND n.enrolled_at IS NOT NULL AND d.seen_at>now()-interval '45 seconds'
    FOR UPDATE OF n""",
        (node, project),
    ).fetchone()


def jobs(db, project):
    return db.execute(
        """SELECT j.id,j.node_id,j.initiator,j.operation,j.settings,j.stage,j.reason,j.progress,
    j.created_at,j.changed_at,j.finished_at FROM application_jobs j JOIN nodes n ON n.id=j.node_id
    WHERE n.project_id=%s ORDER BY (j.finished_at IS NULL) DESC, j.created_at DESC LIMIT 100""",
        (project,),
    ).fetchall()


def current(db, node):
    return db.execute(
        """SELECT *,created_at<now()-interval '10 minutes' AS expired,
    changed_at<now()-interval '2 hours' AS stale FROM application_jobs WHERE node_id=%s AND finished_at IS NULL FOR UPDATE""",
        (node,),
    ).fetchone()


def checked(db, node, job, operation="check"):
    return db.execute(
        """SELECT settings,progress FROM application_jobs WHERE id=%s AND node_id=%s
    AND operation=%s AND stage='ready' AND finished_at>now()-interval '10 minutes'
    AND NOT EXISTS (SELECT 1 FROM application_jobs j WHERE j.node_id=%s AND j.created_at>application_jobs.created_at)
    """,
        (job, node, operation, node),
    ).fetchone()


def create(db, job, node, login, operation, settings, protected):
    db.execute(
        """INSERT INTO application_jobs(id,node_id,initiator,operation,settings,protected)
    VALUES(%s,%s,%s,%s,%s,%s)""",
        (job, node, login, operation, Jsonb(settings), protected),
    )


def progress(db, job, stage, reason, info, finished):
    db.execute(
        """UPDATE application_jobs SET stage=%s,reason=%s,progress=%s,
    protected=CASE WHEN %s THEN NULL ELSE protected END,changed_at=now(),
    finished_at=CASE WHEN %s THEN now() END WHERE id=%s""",
        (
            stage,
            reason,
            Jsonb(info),
            finished or stage not in ("queued", "delivered"),
            finished,
            job,
        ),
    )


def expire(db):
    db.execute("""UPDATE application_jobs SET stage='failed', reason='timeout', protected=NULL,
       changed_at=now(), finished_at=now() WHERE finished_at IS NULL AND
       ((stage IN ('queued','delivered') AND created_at<now()-interval '10 minutes')
        OR changed_at<now()-interval '2 hours')""")
