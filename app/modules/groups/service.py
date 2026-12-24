from uuid import UUID

from psycopg.errors import UniqueViolation

from app.core.errors import ServiceError
from app.database.pool import connect
from app.modules.groups import repository
from app.modules.groups.schemas import Group


def groups(account):
    with connect() as db:
        return repository.list_groups(db, account["project_id"])


def create(data: Group, account):
    with connect() as db:
        row = repository.create(db, account["project_id"], data.name)
        if not row:
            raise ServiceError(409, "Группа с таким именем уже есть")
        return row


def rename(group: UUID, data: Group, account):
    with connect() as db:
        try:
            row = repository.rename(db, data.name, group, account["project_id"])
        except UniqueViolation:
            raise ServiceError(409, "Группа с таким именем уже есть") from None
        if not row:
            raise ServiceError(404, "Группа недоступна")
        return row


def delete(group: UUID, account):
    with connect() as db:
        if not repository.delete(db, group, account["project_id"]):
            raise ServiceError(404, "Группа недоступна")
    return {"ok": True}
