def list_groups(db, project):
    return db.execute(
        "SELECT id,name FROM node_groups WHERE project_id=%s ORDER BY name", (project,)
    ).fetchall()


def create(db, project, name):
    return db.execute(
        """
        INSERT INTO node_groups(project_id,name) VALUES (%s,%s)
        ON CONFLICT DO NOTHING RETURNING id,name
        """,
        (project, name),
    ).fetchone()


def rename(db, name, group, project):
    return db.execute(
        """
        UPDATE node_groups SET name=%s WHERE id=%s AND project_id=%s RETURNING id,name
        """,
        (name, group, project),
    ).fetchone()


def delete(db, group, project):
    return db.execute(
        "DELETE FROM node_groups WHERE id=%s AND project_id=%s RETURNING id",
        (group, project),
    ).fetchone()


def ensure_group(db, project, name):
    db.execute(
        "INSERT INTO node_groups(project_id,name) VALUES (%s,%s) ON CONFLICT DO NOTHING",
        (project, name),
    )
