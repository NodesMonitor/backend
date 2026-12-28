import json
import os
import re
import time
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from app.core.errors import ServiceError
from app.core.security import digest
from app.database.pool import connect
from app.modules.nodes.access import parse_node
from app.modules.updates import repository as updates
from common.v1.update_pb2 import ApplicationJob

from . import repository as repo
from .schemas import (
    AccessProfile,
    BlocklistCheck,
    BlocklistRemoval,
    HostConfirmation,
    HostProfile,
    Plan,
    Settings,
    WebsiteProfile,
)

KEY = Path("/run/secrets/applications")
LEGACY = "remnanode-v1"
V2 = "remnanode-v2"
V3 = "remnanode-v3"
PACKAGE = "remnanode-v4"
STEPS = "checking dependencies download backup configuration firewall site dns website certificate linking starting verifying rollback".split()
ERRORS = set(
    "unsupported occupied installed ssh firewall changed storage download dependencies configuration site starting verifying timeout interrupted rollback_failed invalid busy site_packages public_ip cf_access cf_record dns_mismatch dns_ipv6 site_files nginx http_timeout http_challenge dns_challenge cf_plugin acme_limit acme_contact certificate cert_mount renewal retry_conflict retry_busy".split()
)


STEPS.extend("tuning clock logs docker host_rules".split())
BLOCKLIST_PARTS = ("blocklist_table", "blocklist_units", "blocklist_files")
STEPS.extend(["blocklist_remove", "blocklist_empty", *BLOCKLIST_PARTS])
ERRORS.update(["blocklist_check", "blocklist_remove", "blocklist_backup"])
ERRORS.update("tuning clock logs docker host_rules ipv6 missing_profile conflict checking".split())


def signer():
    return load_pem_private_key(KEY.read_bytes(), None)


def cipher():
    # Separate the encryption key from the signing seed.
    import hashlib

    return AESGCM(hashlib.sha256(b"applications-v1\0" + signer().private_bytes_raw()).digest())


def protect(identifier, value):
    nonce = os.urandom(12)
    return nonce + cipher().encrypt(nonce, json.dumps(value).encode(), str(identifier).encode())


def reveal(identifier, data):
    try:
        return json.loads(cipher().decrypt(data[:12], data[12:], str(identifier).encode()))
    except InvalidTag:
        raise ServiceError(409, "Ключ изменился, введите данные заново") from None


def token(data):
    value = data.get_secret_value() if data else ""
    if not re.fullmatch(r"[a-zA-Z0-9._-]{10,512}", value):
        raise ServiceError(422, "Проверьте токен Cloudflare")
    return value


def save(data, account):
    project = account["project_id"]
    encrypted = protect(project, token(data.token)) if data.token else None
    with connect() as db:
        repo.save(
            db, project, data.settings.model_dump(), encrypted, data.clear_token, data.base_domain
        )
    return {"ok": True}


def view(account):
    project = account["project_id"]
    with connect() as db:
        defaults = repo.defaults(db, project)
        devices = repo.devices(db, project)
        for device in devices:
            # Installation plans also contain ports and other host settings.
            if site := device["website"]:
                device["website"] = {k: site[k] for k in WebsiteProfile.model_fields if k in site}
        return dict(
            devices=devices,
            base_domain=defaults["base_domain"] if defaults else "",
            jobs=repo.jobs(db, project),
            settings=defaults["settings"]
            if defaults
            else Settings.model_construct(panel_ip="").model_dump(),
            has_token=bool(defaults and defaults["cloudflare"]),
            enabled=KEY.is_file(),
        )


def validate_retry(device, previous):
    if device["installed"] and not previous:
        raise ServiceError(409, "На сервере уже есть файлы ноды")
    if previous and str(device["retry_id"]) != str(previous):
        raise ServiceError(409, "Это задание нельзя повторить. Проверьте состояние ноды")


def cloudflare_token(db, project, supplied):
    if supplied:
        return token(supplied)
    defaults = repo.defaults(db, project)
    if not defaults or not defaults["cloudflare"]:
        raise ServiceError(422, "Введите токен Cloudflare")
    return reveal(project, defaults["cloudflare"])


def host_job(db, node, device, job, account, data):
    login = account["login"]
    if device["package_id"] not in (V3, PACKAGE):
        raise ServiceError(409, "Для настройки хоста обновите Helper до 0.5.3")
    if not device["installed"] or device["retry_id"]:
        raise ServiceError(409, "Сначала завершите установку Remnawave Node")
    if isinstance(data, (BlocklistCheck, BlocklistRemoval)) and device["package_id"] != PACKAGE:
        raise ServiceError(409, "Для очистки списка обновите Helper до 0.5.4")
    if isinstance(data, BlocklistCheck):
        repo.create(db, job, node, login, "host_check", {"blocklist": True}, None)
        return
    if not isinstance(data, (HostConfirmation, BlocklistRemoval)):
        key = {HostProfile: "host", AccessProfile: "access", WebsiteProfile: "website"}[type(data)]
        repo.create(db, job, node, login, "host_check", {key: data.model_dump()}, None)
        return
    check = repo.checked(db, node, data.check_id, "host_check")
    if not check or bool(check["settings"].get("blocklist")) != isinstance(data, BlocklistRemoval):
        raise ServiceError(409, "Повторите проверку настроек сервера")
    if isinstance(data, BlocklistRemoval):
        found = set(check["progress"].get("completed", []))
        if "blocklist_empty" in found or found.isdisjoint(BLOCKLIST_PARTS):
            raise ServiceError(409, "Старый список блокировок не найден")
        repo.create(
            db,
            job,
            node,
            login,
            "host_apply",
            {"blocklist": True, "check_id": str(data.check_id)},
            None,
        )
        return
    plan = dict(check["settings"], check_id=str(data.check_id))
    protected = None
    if plan.get("website", {}).get("cloudflare"):
        protected = protect(
            job, dict(token=cloudflare_token(db, account["project_id"], data.token))
        )
    elif data.token is not None:
        raise ServiceError(422, "Для этой операции токен не требуется")
    repo.create(db, job, node, login, "host_apply", plan, protected)


def submit(node, data, account):
    if not KEY.is_file():
        raise ServiceError(409, "Не настроена подпись заданий")
    project = account["project_id"]
    job = uuid4()
    with connect() as db:
        device = repo.lock_device(db, node, project)
        if not device:
            raise ServiceError(404, "Нет связи с совместимым агентом")
        if device["package_id"] not in (PACKAGE, V3, V2):
            raise ServiceError(409, "Обновите Helper до 0.5.2 в разделе «Агенты»")
        if updates.active_job(db, node) or repo.current(db, node):
            raise ServiceError(409, "Нода уже установлена или сервер занят")
        if isinstance(
            data,
            (
                HostProfile,
                AccessProfile,
                WebsiteProfile,
                HostConfirmation,
                BlocklistCheck,
                BlocklistRemoval,
            ),
        ):
            host_job(db, node, device, job, account, data)
        elif isinstance(data, Plan):
            validate_retry(device, data.retry_of)
            repo.create(
                db, job, node, account["login"], "check", data.model_dump(mode="json"), None
            )
        else:
            check = repo.checked(db, node, data.check_id)
            if not check:
                raise ServiceError(409, "Повторите проверку сервера")
            plan = check["settings"]
            validate_retry(device, plan.get("retry_of"))
            if "acme" not in plan["settings"]:
                raise ServiceError(409, "После обновления повторите проверку сервера")
            secret = data.secret.get_secret_value()
            if not re.fullmatch(r"[A-Za-z0-9_+/=.\-]{8,13000}", secret):
                raise ServiceError(422, "Проверьте SECRET_KEY")
            cf = ""
            if plan["settings"]["cloudflare"]:
                cf = cloudflare_token(db, project, data.token)
            plan.update({key: check["progress"][key] for key in ("firewall", "ssh_ports")})
            repo.create(
                db,
                job,
                node,
                account["login"],
                "install",
                plan,
                protect(job, dict(secret=secret, token=cf)),
            )
    return {"id": job}


def command(job, operation, package=PACKAGE):
    fields = {}
    if operation in ("install", "host_apply") and job["protected"]:
        fields = reveal(job["id"], job["protected"])
    body = json.dumps(
        dict(
            package_id=package,
            id=str(job["id"]),
            node=str(job["node_id"]),
            operation=operation,
            expires=int(time.time()) + 60,
            plan=job["settings"],
            **fields,
        ),
        separators=(",", ":"),
    ).encode()
    return ApplicationJob(specification=body, signature=signer().sign(body))


def exchange(req):
    node = parse_node(req.credential.node_id)
    r = req.report
    empty = ApplicationJob()
    with connect() as db:
        if r.node_id != str(node) or not updates.lock_enrollment(
            db, node, digest(req.credential.key)
        ):
            return None
        if r.package_id not in (PACKAGE, V3, V2, LEGACY) or not KEY.is_file():
            return empty
        repo.record(db, node, r.installed, r.package_id)
        job = repo.current(db, node)
        if not job:
            return empty
        # Old helpers may only finish pre-upgrade plans. Never downgrade a DNS-01 job.
        host = job["operation"] in ("host_check", "host_apply")
        if (
            (job["settings"].get("blocklist") and r.package_id != PACKAGE)
            or (host and r.package_id not in (V3, PACKAGE))
            or (r.package_id == LEGACY and "acme" in job["settings"].get("settings", {}))
        ):
            repo.progress(db, job["id"], "failed", "unsupported", {}, True)
            return empty
        pending = job["stage"] in ("queued", "delivered")
        check = job["operation"] in ("check", "host_check")
        if r.job_id == str(job["id"]) and job["stage"] != "queued":
            if r.stage not in STEPS + ["failed", "ready" if check else "succeeded"]:
                return empty
            if r.stage == "ready" and (
                r.firewall not in ("strict", "preserve")
                or not r.ssh_ports
                or len(r.ssh_ports) > 16
                or not all(0 < p <= 65535 for p in r.ssh_ports)
            ):
                return empty
            if r.stage == "succeeded" and not r.installed:
                return empty
            info = dict(
                ssh_ports=list(r.ssh_ports)[:16],
                firewall=r.firewall if r.firewall in ("strict", "preserve") else "",
                received_bytes=r.received_bytes,
                total_bytes=r.total_bytes,
                elapsed=r.elapsed,
                completed=[step for step in STEPS if step in r.completed],
            )
            reason = (r.reason if r.reason in ERRORS else "invalid") if r.stage == "failed" else ""
            if job["progress"] != info or job["stage"] != r.stage:
                repo.progress(
                    db,
                    job["id"],
                    r.stage,
                    reason,
                    info,
                    r.stage in ("failed", "ready", "succeeded"),
                )
            if not check and r.stage == "firewall":
                return command(job, "confirm", r.package_id)
        elif job["stale"] or (pending and job["expired"]):
            repo.progress(db, job["id"], "failed", "timeout", {}, True)
        elif pending:
            if job["stage"] == "queued":
                repo.progress(db, job["id"], "delivered", "", {}, False)
            return command(job, job["operation"], r.package_id)
        return empty


def expire():
    with connect() as db:
        repo.expire(db)
