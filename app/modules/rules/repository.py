def list_rules(db, project):
    return db.execute(
        """
        SELECT source,enabled,threshold,hold_minutes FROM alert_rules WHERE project_id=%s
        """,
        (project,),
    ).fetchall()


def upsert_rule(db, project, source, rule):
    db.execute(
        """
        INSERT INTO alert_rules(project_id,source,enabled,threshold,hold_minutes)
        VALUES (%s,%s,%s,%s,%s)
        ON CONFLICT(project_id,source) DO UPDATE SET
            enabled=excluded.enabled,threshold=excluded.threshold,
            hold_minutes=excluded.hold_minutes,revision=excluded.revision
        WHERE (alert_rules.enabled,alert_rules.threshold,alert_rules.hold_minutes)
            IS DISTINCT FROM (excluded.enabled,excluded.threshold,excluded.hold_minutes)
        """,
        (project, source, rule.enabled, rule.threshold, rule.hold_minutes),
    )
