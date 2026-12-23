from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.database.pool import connect

DEFAULTS = {"cpu": (90, 5), "ram": (95, 3), "disk": (85, 0)}


class Rule(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    enabled: bool
    threshold: int = Field(ge=1, le=99)
    hold_minutes: int = Field(ge=0, le=1440)


def routes(user):
    router = APIRouter(prefix="/api/rules")

    @router.get("")
    def rules(account=Depends(user)):
        with connect() as db:
            rows = db.execute("""
                SELECT source,enabled,threshold,hold_minutes FROM alert_rules WHERE project_id=%s
            """, (account["project_id"],)).fetchall()
        result = {source: dict(enabled=False, threshold=value, hold_minutes=minutes)
                  for source, (value, minutes) in DEFAULTS.items()}
        for row in rows:
            source = row.pop("source")
            result[source] = row
        return result

    @router.post("/{source}")
    def update(source: Literal["cpu", "ram", "disk"], rule: Rule, account=Depends(user)):
        with connect() as db:
            db.execute("""
                INSERT INTO alert_rules(project_id,source,enabled,threshold,hold_minutes)
                VALUES (%s,%s,%s,%s,%s)
                ON CONFLICT(project_id,source) DO UPDATE SET
                    enabled=excluded.enabled,threshold=excluded.threshold,
                    hold_minutes=excluded.hold_minutes,revision=excluded.revision
                WHERE (alert_rules.enabled,alert_rules.threshold,alert_rules.hold_minutes)
                    IS DISTINCT FROM (excluded.enabled,excluded.threshold,excluded.hold_minutes)
            """, (account["project_id"], source, rule.enabled, rule.threshold, rule.hold_minutes))
        return rule

    return router
