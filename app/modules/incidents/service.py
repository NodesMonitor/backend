from app.database.pool import connect
from app.modules.incidents import repository
from app.modules.incidents.schemas import Transition
from app.modules.notifications.service import enqueue


def persist(event: Transition):
    with connect() as db:
        if not repository.claim_event(db, event.event_id):
            return
        node = repository.get_node(db, event.node_id)
        if not node:
            return
        if event.action == "open":
            repository.open_incident(db, event)
        else:
            updated = repository.close_incident(db, event)
            if not updated:
                return
        enqueue(db, event, node)


def active_count(account):
    with connect() as db:
        return repository.active_count(db, account["project_id"])


def incidents(account, active: bool, offset: int, limit: int):
    with connect() as db:
        return repository.list_incidents(db, account["project_id"], active, limit, offset)
