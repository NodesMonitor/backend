from typing import Literal

from app.database.pool import connect
from app.modules.rules import repository
from app.modules.rules.schemas import Rule

DEFAULTS = {"cpu": (90, 5), "ram": (95, 3), "disk": (85, 0)}


def rules(account):
    with connect() as db:
        rows = repository.list_rules(db, account["project_id"])
    result = {
        source: dict(enabled=False, threshold=value, hold_minutes=minutes)
        for source, (value, minutes) in DEFAULTS.items()
    }
    for row in rows:
        source = row.pop("source")
        result[source] = row
    return result


def update(source: Literal["cpu", "ram", "disk"], rule: Rule, account):
    with connect() as db:
        repository.upsert_rule(db, account["project_id"], source, rule)
    return rule
