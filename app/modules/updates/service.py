import re
from pathlib import Path
from uuid import UUID

from app.core.errors import ServiceError
from app.core.security import digest
from app.database.pool import connect
from app.modules.applications import repository as applications
from app.modules.nodes.access import parse_node
from app.modules.updates import repository
from app.modules.updates.schemas import VERSION, Request
from common.v1.update_pb2 import UpdateJob

ROOT = Path("/releases")
PACKAGE = re.compile(rf"(agent|helper)-({VERSION})-(amd64|arm64)\.nmu")
STAGES = ("queued", "delivered", "checking", "applying", "verifying", "rolling_back")
REASONS = {
    "",
    "untrusted",
    "digest",
    "incompatible",
    "download",
    "storage",
    "apply",
    "timeout",
    "interrupted",
    "rollback_failed",
    "busy",
    "invalid",
    "helper_unavailable",
}


def releases():
    return [
        dict(component=m[1], version=m[2], arch=m[3])
        for f in ROOT.glob("*.nmu")
        if (m := PACKAGE.fullmatch(f.name)) and not f.is_symlink() and f.is_file()
    ]


def exchange(req) -> UpdateJob | None:
    node = parse_node(req.credential.node_id)
    with connect() as db:
        return _exchange(db, node, req)


def _exchange(db, node, req):
    empty = UpdateJob()
    if not repository.lock_enrollment(db, node, digest(req.credential.key)):
        return None
    if req.arch not in ("amd64", "arm64") or not all(
        re.fullmatch(VERSION, v) for v in (req.agent_version, req.helper_version)
    ):
        return empty
    repository.record_device(db, node, req.arch, req.agent_version, req.helper_version)
    job = repository.lock_job(db, node)
    if not job:
        return empty
    result = req.result
    installed = req.agent_version if job["component"] == "agent" else req.helper_version
    if job["stage"] == "queued":
        repository.mark_delivered(db, job["id"])
    elif result.id == str(job["id"]):
        stage = result.stage
        if stage in ("succeeded", "failed") and result.reason in REASONS:
            if stage == "succeeded" and (
                installed != job["version"] or result.rolled_back or result.reason
            ):
                return empty
            if result.rolled_back and installed != job["previous"]:
                return empty
            repository.finish(db, stage, result.reason, result.rolled_back, installed, job["id"])
            if (
                stage == "succeeded"
                and job["follow_agent"]
                and newer(job["version"], req.agent_version)
            ):
                next_job = repository.create_job(
                    db, node, "agent", job["version"], req.agent_version, job["initiator"]
                )
                repository.mark_delivered(db, next_job["id"])
                return UpdateJob(
                    id=str(next_job["id"]),
                    node_id=str(node),
                    component="agent",
                    version=job["version"],
                )
            return empty
        if stage in STAGES and STAGES.index(stage) > STAGES.index(job["stage"]):
            repository.advance(db, stage, job["id"])
    return UpdateJob(
        id=str(job["id"]), node_id=str(node), component=job["component"], version=job["version"]
    )


def list_updates(account):
    project = account["project_id"]
    with connect() as db:
        devices = repository.devices(db, project)
        jobs = repository.jobs(db, project)
        audit = repository.audit(db, project)
    packages = releases()
    for device in devices:
        device["target"] = target(device, packages)
    return dict(devices=devices, jobs=jobs, audit=audit, releases=packages)


def create(node: UUID, data: Request, account):
    with connect() as db:
        device = repository.lock_device(db, account["project_id"], node)
        if not device:
            raise ServiceError(404, "Обновление недоступно для этого сервера")
        if applications.current(db, node):
            raise ServiceError(409, "Сервер занят установкой приложения")
        if repository.active_job(db, node):
            raise ServiceError(409, "Для сервера уже запущено обновление")
        current = device[data.component]
        if (
            data.version.partition(".")[0] != current.partition(".")[0]
            or tuple(map(int, data.version.split("."))) <= tuple(map(int, current.split(".")))
            or dict(**data.model_dump(), arch=device["arch"]) not in releases()
        ):
            raise ServiceError(422, "Выберите доступную более новую версию")
        return repository.create_job(
            db, node, data.component, data.version, current, account["login"]
        )


def parts(version):
    return tuple(map(int, version.split(".")))


def newer(version, current):
    return parts(version)[0] == parts(current)[0] and parts(version) > parts(current)


def target(device, packages):
    # A partial upgrade can resume after a failed Agent without reinstalling Helper.
    available = {(p["component"], p["version"]) for p in packages if p["arch"] == device["arch"]}
    options = [
        v
        for component, v in available
        if component == "helper"
        and ("agent", v) in available
        and all(v == device[c] or newer(v, device[c]) for c in ("helper", "agent"))
        and not v == device["agent"] == device["helper"]
    ]
    return max(options, key=parts, default=None)


def batch(data, account):
    targets = {item.node_id: item.version for item in data.targets}
    if len(targets) != len(data.targets):
        raise ServiceError(422, "Сервер указан дважды")
    packages = releases()
    created = []
    with connect() as db:
        # Atomic scheduling with a consistent lock order across overlapping batches.
        for node, version in sorted(targets.items()):
            device = repository.lock_device(db, account["project_id"], node)
            if not device:
                raise ServiceError(404, "Нет свежего сигнала от выбранного сервера")
            if applications.current(db, node) or repository.active_job(db, node):
                raise ServiceError(409, "Сервер уже выполняет задание")
            if version != target(device, packages):
                raise ServiceError(409, "Доступные версии изменились. Обновите список серверов")
            component = "helper" if device["helper"] != version else "agent"
            job = repository.create_job(
                db,
                node,
                component,
                version,
                device[component],
                account["login"],
                follow_agent=component == "helper" and device["agent"] != version,
            )
            created.append(job["id"])
    return {"jobs": created}
