import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from app.database.pool import connect
from app.modules.applications import service
from app.modules.nodes import access
from backend.v1.access_pb2 import ApplicationRequest
from common.v1.update_pb2 import ApplicationReport


def test_project_domain(accounts):
    a, b = accounts
    api = "/api/applications"
    values = {"settings": {"panel_ip": "192.0.2.15"}}
    for domain in (
        "localhost",
        "https://example.com",
        "*.example.org",
        "a-.example.org",
        ".",
        "a." * 118 + "io",
    ):
        assert a.post(api + "/defaults", json=dict(values, base_domain=domain)).status_code == 422
    assert a.post(api + "/defaults", json=dict(values, base_domain=" Us.Example.Org. ")).is_success
    assert a.post(api + "/defaults", json=values).is_success
    state = a.get(api).json()
    assert state["base_domain"] == "us.example.org" and "base_domain" not in state["settings"]
    assert b.get(api).json()["base_domain"] == ""
    assert a.post(api + "/defaults", json=dict(values, base_domain="")).is_success
    assert a.get(api).json()["base_domain"] == ""


def test_legacy_blocklist(accounts, tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "signer"
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    monkeypatch.setattr(service, "KEY", path)
    a, b = accounts
    node, token = a.post("/api/nodes", json={"name": "Legacy"}).json()["token"].split(".")
    cred = access.redeem(node, token)
    url = f"/api/applications/{node}/"
    check, remove = url + "blocklist/check", url + "blocklist/remove"

    def exchange(pkg=service.PACKAGE, **fields):
        return service.exchange(
            ApplicationRequest(
                credential=cred,
                report=ApplicationReport(node_id=node, package_id=pkg, installed=True, **fields),
            )
        )

    exchange(service.V3)
    assert a.post(check, json={}).status_code == 409
    assert a.post(url + "host/check", json={"groups": ["logs"]}).status_code == 201
    legacy = json.loads(exchange(service.V3).specification)
    assert legacy["package_id"] == service.V3
    exchange(service.V3, job_id=legacy["id"], stage="ready", firewall="preserve", ssh_ports=[22])
    exchange()
    assert a.post(remove, json=dict(check_id=legacy["id"], confirmed=True)).status_code == 409
    assert b.post(check, json={}).status_code == 404
    assert a.post(check, json={"table": "other"}).status_code == 422
    for part in ("blocklist_empty", "blocklist_table"):
        review = a.post(check, json={}).json()["id"]
        assert json.loads(exchange().specification)["plan"] == {"blocklist": True}
        exchange(
            job_id=review, stage="ready", firewall="preserve", ssh_ports=[22], completed=[part]
        )
        body = dict(check_id=review, confirmed=True)
        assert a.post(url + "host/apply", json=body).status_code == 409
        assert a.post(remove, json=dict(body, confirmed=False)).status_code == 422
        assert b.post(remove, json=body).status_code == 404
        response = a.post(remove, json=body)
        if part == "blocklist_empty":
            assert response.status_code == 409
            continue
        assert response.status_code == 201
        job = exchange()
        key.public_key().verify(job.signature, job.specification)
        assert json.loads(job.specification)["plan"] == {"blocklist": True, "check_id": review}
        done = response.json()["id"]
        assert (
            json.loads(exchange(job_id=done, stage="firewall").specification)["operation"]
            == "confirm"
        )
        exchange(job_id=done, stage="succeeded")
        assert a.post(remove, json=body).status_code == 409


def test_install(accounts, tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "signer"
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    monkeypatch.setattr(service, "KEY", path)
    a, b = accounts
    node, token = a.post("/api/nodes", json={"name": "Test"}).json()["token"].split(".")
    cred = access.redeem(node, token)

    def exchange(**fields):
        return service.exchange(
            ApplicationRequest(
                credential=cred,
                report=ApplicationReport(node_id=node, package_id=service.PACKAGE, **fields),
            )
        )

    exchange()
    api = "/api/applications"
    url = api + "/" + node + "/"
    settings = {
        "panel_ip": "192.0.2.15",
        "site": True,
        "cloudflare": True,
        "email": "a@example.org",
    }
    cf = "OnlyForTestsCF"
    assert a.post(api + "/defaults", json={"settings": settings, "token": cf}).is_success
    assert a.get(api).json()["has_token"] and not b.get(api).json()["has_token"]
    plan = {"domain": "node.example.org", "settings": settings}
    assert b.post(url + "check", json=plan).status_code == 404
    assert (
        a.post(url + "check", json=dict(plan, settings=dict(settings, tcp=[2222, 443]))).status_code
        == 422
    )
    for extra in (dict(acme="bogus"), dict(acme="dns-01", cloudflare=False)):
        bad = dict(plan, settings=dict(settings, **extra))
        assert a.post(url + "check", json=bad).status_code == 422
    service.exchange(
        ApplicationRequest(
            credential=cred, report=ApplicationReport(node_id=node, package_id=service.LEGACY)
        )
    )
    assert a.post(url + "check", json=plan).status_code == 409
    exchange()
    check = a.post(url + "check", json=plan).json()["id"]
    assert a.post(url + "check", json=plan).status_code == 409
    cmd = exchange()
    key.public_key().verify(cmd.signature, cmd.specification)
    assert json.loads(cmd.specification)["operation"] == "check"
    assert json.loads(cmd.specification)["plan"]["settings"]["acme"] == "auto"
    exchange(job_id=check, stage="ready", firewall="strict", ssh_ports=[23])
    secret = "OnlyForTestsNode"
    install = {"confirmed": True, "secret": secret, "check_id": check}
    assert a.post(url + "install", json=dict(install, confirmed=False)).status_code == 422
    job = a.post(url + "install", json=install).json()["id"]
    cmd = exchange()
    key.public_key().verify(cmd.signature, cmd.specification)
    fields = json.loads(cmd.specification)
    assert (
        fields["secret"] == secret and fields["token"] == cf and fields["plan"]["ssh_ports"] == [23]
    )
    with connect() as db:
        data = db.execute("select protected from application_jobs where id=%s", (job,)).fetchone()[
            "protected"
        ]
        assert secret.encode() not in data and cf.encode() not in data
    assert (
        json.loads(exchange(job_id=job, stage="firewall").specification)["operation"] == "confirm"
    )
    exchange(
        job_id=job,
        stage="failed",
        reason="http_timeout",
        installed=True,
        completed=["website", "rollback", secret],
    )
    result = a.get(api).json()
    assert result["devices"][0]["retry_id"] == job
    assert result["jobs"][0]["reason"] == "http_timeout"
    retry = dict(plan, retry_of=job, settings=dict(settings, acme="dns-01"))
    assert b.post(url + "check", json=retry).status_code == 404
    assert a.post(url + "check", json=plan).status_code == 409
    assert a.post(url + "check", json=dict(retry, retry_of=check)).status_code == 409
    check = a.post(url + "check", json=retry).json()["id"]
    assert json.loads(exchange(installed=True).specification)["plan"]["retry_of"] == job
    exchange(job_id=check, stage="ready", installed=True, firewall="strict", ssh_ports=[23])
    assert (
        a.post(url + "install", json=dict(install, check_id=check, confirmed=False)).status_code
        == 422
    )
    retried = a.post(url + "install", json=dict(install, check_id=check)).json()["id"]
    body = json.loads(exchange(installed=True).specification)
    assert body["plan"]["retry_of"] == job and body["plan"]["settings"]["acme"] == "dns-01"
    exchange(job_id=retried, stage="succeeded", installed=True, completed=["checking", secret])
    assert a.post(url + "check", json=retry).status_code == 409
    response = a.get(api)
    assert secret not in response.text and cf not in response.text
    assert response.json()["jobs"][0]["stage"] == "succeeded"
    current = response.json()["devices"][0]["website"]
    assert current["domain"] == plan["domain"] and "panel_ip" not in current
    assert not b.get(api).json()["jobs"]
    profile = {"groups": ["transport", "logs"]}
    preview = url + "host/check"
    apply = url + "host/apply"
    assert b.post(preview, json=profile).status_code == 404
    assert a.post(preview, json={"groups": ["shell"]}).status_code == 422
    assert a.post(preview, json={**profile, "ipv6_ports": True}).status_code == 422
    assert a.post(preview, json={"groups": [], "tcp": [0]}).status_code == 422
    assert a.post(preview, json={**profile, "secret": "ignored"}).status_code == 422
    service.exchange(
        ApplicationRequest(
            credential=cred,
            report=ApplicationReport(node_id=node, package_id=service.V2, installed=True),
        )
    )
    assert a.post(preview, json=profile).status_code == 409
    exchange(installed=True)
    review = a.post(preview, json=profile).json()["id"]
    assert a.post(preview, json=profile).status_code == 409
    assert json.loads(exchange(installed=True).specification)["operation"] == "host_check"
    exchange(job_id=review, stage="ready", installed=True, firewall="preserve", ssh_ports=[22])
    confirmation = {"check_id": review, "confirmed": True}
    assert a.post(apply, json=dict(confirmation, confirmed=False)).status_code == 422
    assert a.post(apply, json=dict(confirmation, check_id=check)).status_code == 409
    assert b.post(apply, json=confirmation).status_code == 404
    applied = a.post(apply, json=confirmation).json()["id"]
    cmd = exchange(installed=True)
    key.public_key().verify(cmd.signature, cmd.specification)
    body = json.loads(cmd.specification)
    assert body["operation"] == "host_apply" and body["plan"]["check_id"] == review
    assert body["plan"]["host"]["groups"] == profile["groups"] and "secret" not in body
    ack = exchange(job_id=applied, stage="firewall", installed=True)
    assert json.loads(ack.specification)["operation"] == "confirm"
    exchange(job_id=applied, stage="succeeded", installed=True)
    assert a.post(apply, json=confirmation).status_code == 409
    for bad in (
        {"api_port": 22},
        {"panel_ip": "127.0.0.1"},
        {"site": True},
        {"site": False, "cloudflare": True},
    ):
        assert a.post(preview, json=bad).status_code == 422
    website = dict(
        site=True, domain="maple482951.example.org", email="test@example.org", cloudflare=True
    )
    for option, name in (({"api_port": 3333}, "access"), (website, "website")):
        review = a.post(preview, json=option).json()["id"]
        checked = json.loads(exchange(installed=True).specification)
        assert name in checked["plan"] and "token" not in checked
        exchange(job_id=review, stage="ready", installed=True, firewall="preserve", ssh_ports=[22])
        assert a.get(api).json()["devices"][0]["website"] == current
        applied = a.post(apply, json=dict(check_id=review, confirmed=True)).json()["id"]
        target = json.loads(exchange(installed=True).specification)
        assert target.get("token") == (cf if name == "website" else None)
        assert cf not in a.get(api).text
        exchange(job_id=applied, stage="succeeded", installed=True)
    assert a.get(api).json()["devices"][0]["website"]["domain"] == website["domain"]
    assert not b.get(api).json()["devices"]
    with connect() as db:
        assert not db.execute(
            "select protected from application_jobs where id=%s", (job,)
        ).fetchone()["protected"]
    exchange()
    second = a.post(url + "check", json=plan).json()["id"]
    exchange()
    exchange(job_id=second, stage="ready", firewall="preserve", ssh_ports=[22])
    pending = a.post(url + "install", json=dict(install, check_id=second)).json()["id"]
    with connect() as db:
        db.execute(
            "UPDATE application_jobs SET created_at=now()-interval '11 minutes' WHERE id=%s",
            (pending,),
        )
    service.expire()
    with connect() as db:
        expired = db.execute(
            "SELECT stage,protected FROM application_jobs WHERE id=%s", (pending,)
        ).fetchone()
        assert expired == dict(stage="failed", protected=None)
    assert a.post("/api/nodes/" + node + "/revoke").is_success
    assert exchange() is None
