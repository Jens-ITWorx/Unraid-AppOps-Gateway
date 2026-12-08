from __future__ import annotations

import hashlib
import json
from contextlib import nullcontext
from datetime import UTC, datetime

import pytest
from sqlmodel import Session, SQLModel, create_engine, select


_JOB_ID = "forge-install-" + "d" * 64
_REVISION = "059" + "a" * 37
_APP_OPS_REVISION = "b" * 40
_WORKSPACE_DIGEST = "sha256:" + "b" * 64
_FRONTDOOR_DIGEST = "sha256:" + "c" * 64
_NETWORK = "itworx-mcp-hub-npm"


@pytest.fixture
def route_db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'forge-route-stage.db'}")
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        yield engine, session
    engine.dispose()


def _job(session, *, status="deployed"):
    from backend.app.db.models import DeploymentJob
    from backend.app.services.forge_bootstrap_apply import _sha256

    plan = {
        "api_version": "itworx.forge-first-install/v1",
        "revision": _REVISION,
        "workspace_image_digest": _WORKSPACE_DIGEST,
        "frontdoor_image_digest": _FRONTDOOR_DIGEST,
        "preflight_job_id": "forge-preflight-" + "e" * 16,
        "preflight_sha256": "f" * 64,
    }
    historical = {
        "apiVersion": "itworx.forge-first-install/v1",
        "status": "deployed",
        "request": "2" * 64,
        "repository": "jens/itworx-forge",
        "revision": _REVISION,
        "operation": "forge_first_install",
        "workspaceImageDigest": _WORKSPACE_DIGEST,
        "frontdoorImageDigest": _FRONTDOOR_DIGEST,
        "receipt": {
            "revision": _REVISION,
            "workspaceImageDigest": _WORKSPACE_DIGEST,
            "frontdoorImageDigest": _FRONTDOOR_DIGEST,
            "migration": {"service": "migrate", "status": "completed", "result": "succeeded"},
            "health": {
                "status": "healthy",
                "services": ["api", "dashboard", "itworx-forge", "postgres", "worker"],
            },
        },
    }
    job = DeploymentJob(
        id=_JOB_ID,
        application_id="itworx-forge",
        repository="jens/itworx-forge",
        revision=_REVISION,
        plan_sha256=_sha256(plan),
        idempotency_sha256="1" * 64,
        status=status,
        stage="controller_deployed" if status == "deployed" else "applying",
        plan_json=plan,
        preflight_json={
            "apiVersion": "itworx.forge-bootstrap-preflight/v1",
            "jobId": plan["preflight_job_id"],
            "sha256": plan["preflight_sha256"],
        },
        evidence_json={"profile": "forge-first-install", "controller": historical},
        broker_request_id="2" * 64,
        completed_at=datetime.now(UTC) if status == "deployed" else None,
    )
    session.add(job)
    session.commit()
    return job


def _ready(job_id=_JOB_ID, *, status="ready", observed_at=None, migration_completed=True):
    from backend.app.schemas.forge_runtime_readiness import _RUNTIME_SERVICES

    return {
        "status": status,
        "message": {
            "ready": "forge_runtime_ready",
            "not_ready": "forge_runtime_not_ready",
            "unavailable": "forge_runtime_readiness_unavailable",
        }[status],
        "target": "itworx-forge",
        "jobId": job_id,
        "revision": _REVISION,
        "workspaceImageDigest": _WORKSPACE_DIGEST,
        "frontdoorImageDigest": _FRONTDOOR_DIGEST,
        "observedAt": int(datetime.now(UTC).timestamp()) if observed_at is None else observed_at,
        "health": {
            "status": "healthy" if status == "ready" else "not_ready",
            "services": [
                {"name": name, "status": "healthy" if status == "ready" else "not_ready"}
                for name in _RUNTIME_SERVICES
            ],
        },
        "migrationCompleted": migration_completed,
        "controllerArtifact": {
            "controllerVersion": "2.4.1",
            "sourceRepository": "jens/unraid-appops-gateway",
            "sourceRevision": _APP_OPS_REVISION,
            "sourceTree": "3" * 40,
            "artifactSha256": "4" * 64,
        },
    }


def _route_host(owner: str, *, enabled=False, domains=None):
    return {
        "id": 31,
        "domain_names": ["forge.example.com"] if domains is None else domains,
        "forward_scheme": "http",
        "forward_host": "itworx-forge",
        "forward_port": 8080,
        "access_list_id": 0,
        "certificate_id": 0,
        "enabled": enabled,
        "ssl_forced": False,
        "http2_support": False,
        "hsts_enabled": False,
        "hsts_subdomains": False,
        "caching_enabled": False,
        "block_exploits": True,
        "allow_websocket_upgrade": False,
        "trust_forwarded_proto": False,
        "locations": [],
        "advanced_config": "",
        "meta": {"appops_forge_route_id": owner},
    }


class _FakeNpm:
    def __init__(
        self,
        hosts=None,
        *,
        create_error=None,
        permission_denied=False,
        host_enabled=False,
        endpoint="https://npm.example",
    ):
        self.hosts = list(hosts or [])
        self.verified_tls = True
        self.endpoint_sha256 = hashlib.sha256(endpoint.encode("ascii")).hexdigest()
        self.create_error = create_error
        self.permission_denied = permission_denied
        self.host_enabled = host_enabled
        self.calls = []
        self.ownership_id = None

    def forge_route_session(self):
        return self

    def list_forge_route_hosts(self):
        self.calls.append("GET")
        return list(self.hosts)

    def create_forge_disabled_proxy_host(self, ownership_id):
        if self.permission_denied:
            self.calls.append("PERMISSION_DENIED")
            from backend.app.connectors.nginx_proxy_manager import _NpmForgeRoutePermissionDenied

            raise _NpmForgeRoutePermissionDenied()
        self.calls.append("POST")
        self.ownership_id = ownership_id
        if self.create_error:
            raise RuntimeError("secret-looking raw upstream detail must not escape")
        self.hosts.append(_route_host(ownership_id, enabled=self.host_enabled))
        return {"id": 31}


class _FakePortainer:
    def __init__(self, result=None):
        self.result = result or {
            "status": "ready",
            "network": _NETWORK,
            "npmAttached": True,
            "frontdoorAttached": True,
        }
        self.calls = 0

    def forge_route_network_readiness(self):
        self.calls += 1
        return self.result


def _allow_route_policy(session):
    from backend.app.db.models import Policy

    policy = Policy(
        id="policy-forge-route-stage",
        action="forge.route.stage",
        target="itworx-forge",
        manual="allowed",
        voice="blocked",
        risk="critical",
    )
    session.add(policy)
    session.commit()
    return policy


def _wire_service(monkeypatch, *, ready=None, after_readiness=None):
    from backend.app.services import forge_route_stage
    from backend.app.services.forge_bootstrap_apply import ForgeBootstrapApplyService

    monkeypatch.setattr(forge_route_stage, "_forge_oidc_process_lock", lambda: nullcontext())
    monkeypatch.setattr(forge_route_stage, "_secret_store_ready", lambda: True)

    def current_readiness(_service, session, job_id):
        if after_readiness is not None:
            after_readiness(session)
        return ready or _ready(job_id)

    monkeypatch.setattr(ForgeBootstrapApplyService, "current_readiness", current_readiness)
    monkeypatch.setattr(forge_route_stage, "_audit", lambda *args, **kwargs: True)
    return forge_route_stage


def test_stage_persists_encrypted_one_shot_intent_before_single_fixed_post(
    route_db, monkeypatch
):
    from backend.app.db.models import Secret
    from backend.app.services.secret_store import get_secret

    engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm()
    fake_portainer = _FakePortainer()
    stage = _wire_service(monkeypatch)
    observed_intent = []
    original_create = fake_npm.create_forge_disabled_proxy_host
    observer_errors = []

    def inspect_intent_before_post(owner):
        try:
            with Session(engine) as observer:
                secret_ref = stage._journal_secret_ref(job.id)
                row = observer.get(Secret, secret_ref)
                assert row is not None
                assert "route-stage-key-0001" not in row.encrypted_value
                assert owner not in row.encrypted_value
                record = json.loads(get_secret(observer, secret_ref, touch=False))
                assert record["phase"] == "pending"
                assert record["idempotencyKeySha256"] == __import__("hashlib").sha256(
                    b"route-stage-key-0001"
                ).hexdigest()
                assert record["ownershipId"] == owner
                expected_endpoint = hashlib.sha256(b"https://npm.example").hexdigest()
                assert record["npmEndpointSha256"] == expected_endpoint
                assert "npm.example" not in json.dumps(record)
                assert "nonce" not in record
                observed_intent.append(record)
        except Exception as exc:
            observer_errors.append(repr(exc))
            raise
        return original_create(owner)

    fake_npm.create_forge_disabled_proxy_host = inspect_intent_before_post
    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0001",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=fake_portainer,
    )

    assert observed_intent, {"result": result, "calls": fake_npm.calls, "errors": observer_errors}
    assert result["status"] == "host_staged_disabled", result
    assert result["routeState"] == "host_staged_disabled"
    assert result["routed"] is False
    assert result["hostname"] == "forge.example.com"
    assert fake_npm.calls == ["GET", "POST", "GET"]
    assert fake_portainer.calls == 1
    assert observed_intent[0]["revision"] == _REVISION
    assert observed_intent[0]["desired"]["trust_forwarded_proto"] is False
    assert observed_intent[0]["desired"]["locations"] == []
    assert observed_intent[0]["workspaceImageDigest"] == _WORKSPACE_DIGEST
    assert observed_intent[0]["frontdoorImageDigest"] == _FRONTDOOR_DIGEST
    assert "secret-looking raw upstream detail" not in json.dumps(result)


def test_stage_records_permission_denial_as_aborted_before_post(route_db, monkeypatch):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm(permission_denied=True)
    stage = _wire_service(monkeypatch)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0001",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    state, record = forge_route_stage._load_record(session, job.id)
    assert result["status"] == "blocked"
    assert result["message"] == "forge_route_npm_permission_required"
    assert fake_npm.calls == ["GET", "PERMISSION_DENIED"]
    assert "POST" not in fake_npm.calls
    assert state == "present" and record is not None
    assert record["phase"] == "aborted_before_post"


@pytest.mark.parametrize(
    "readiness,network",
    [
        (_ready(status="not_ready"), None),
        (_ready(observed_at=1), None),
        (_ready(migration_completed=False), None),
        (None, {"status": "ready", "network": _NETWORK, "npmAttached": True, "frontdoorAttached": "true"}),
    ],
)
def test_stage_fails_closed_on_stale_or_incomplete_readiness_or_network(
    route_db, monkeypatch, readiness, network
):
    engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm()
    fake_portainer = _FakePortainer(network) if network is not None else _FakePortainer()
    stage = _wire_service(monkeypatch, ready=readiness)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0002",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=fake_portainer,
    )

    assert result["status"] == "blocked"
    assert "POST" not in fake_npm.calls


@pytest.mark.parametrize(
    "field,value",
    [
        ("jobId", "forge-install-" + "9" * 64),
        ("revision", "f" * 40),
        ("workspaceImageDigest", "sha256:" + "9" * 64),
        ("frontdoorImageDigest", "sha256:" + "8" * 64),
    ],
)
def test_stage_fails_closed_on_wrong_current_readiness_identity(route_db, monkeypatch, field, value):
    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm()
    readiness = _ready(job.id)
    readiness[field] = value
    stage = _wire_service(monkeypatch, ready=readiness)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-wrong-readiness-01",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert result["status"] == "blocked"
    assert fake_npm.calls.count("POST") == 0


@pytest.mark.parametrize("case", ["job_status", "repository", "target", "profile_receipt"])
def test_stage_fails_closed_on_nonexact_first_install_job(route_db, monkeypatch, case):
    from backend.app.services.forge_bootstrap_apply import _sha256

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    if case == "job_status":
        job.status = "applying"
    elif case == "repository":
        job.repository = "jens/another-repository"
    elif case == "target":
        job.application_id = "another-target"
    else:
        job.plan_json = {**job.plan_json, "frontdoor_image_digest": "sha256:" + "9" * 64}
        job.plan_sha256 = _sha256(job.plan_json)
    session.add(job)
    session.commit()
    fake_npm = _FakeNpm()
    stage = _wire_service(monkeypatch)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-nonexact-job-01",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert result["status"] == "blocked"
    assert fake_npm.calls == []


@pytest.mark.parametrize(
    "domain,expected_status",
    [
        ("*.example.com", "conflict"),
        ("*.tech", "conflict"),
        ("*.unrelated.example", "host_staged_disabled"),
    ],
)
def test_stage_blocks_covering_wildcards_but_allows_unrelated_wildcard(
    route_db, monkeypatch, domain, expected_status
):
    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm([_route_host("froute-" + "8" * 32, domains=[domain])])
    stage = _wire_service(monkeypatch)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-wildcard-0001",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert result["status"] == expected_status
    assert fake_npm.calls.count("POST") == (1 if expected_status == "host_staged_disabled" else 0)


def test_stage_rejects_malformed_npm_domain_inventory_without_post(route_db, monkeypatch):
    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm([_route_host("froute-" + "8" * 32, domains=["bad..example.com"])])
    stage = _wire_service(monkeypatch)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-malformed-domain-01",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert result["status"] == "failed"
    assert fake_npm.calls == ["GET"]


def test_stage_lock_time_policy_recheck_prevents_npm_post(route_db, monkeypatch):
    engine, session = route_db
    job = _job(session)
    policy = _allow_route_policy(session)
    fake_npm = _FakeNpm()
    stage = _wire_service(
        monkeypatch,
        after_readiness=lambda active_session: _block_route_policy(active_session),
    )

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0003",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    session.refresh(policy)
    assert result["status"] == "blocked"
    assert policy.manual == "blocked"
    assert "POST" not in fake_npm.calls


def test_readiness_expiring_after_intent_commit_aborts_before_npm_post(route_db, monkeypatch):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm()
    fake_time = [1000]
    monkeypatch.setattr(forge_route_stage.time, "time", lambda: fake_time[0])
    stage = _wire_service(monkeypatch, ready=_ready(job.id, observed_at=1000))
    original_save = stage._save_record
    first_save = [True]

    def save_then_expire(active_session, record):
        result = original_save(active_session, record)
        if first_save[0]:
            first_save[0] = False
            fake_time[0] = 1031
        return result

    monkeypatch.setattr(stage, "_save_record", save_then_expire)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-expired-ready-01",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert result["status"] == "blocked"
    assert result["message"] == "forge_route_current_readiness_expired"
    assert "POST" not in fake_npm.calls


def _block_route_policy(session):
    from backend.app.db.models import Policy

    policy = session.exec(select(Policy).where(Policy.action == "forge.route.stage")).one()
    policy.manual = "blocked"
    session.add(policy)
    session.commit()


def test_foreign_host_collision_is_conflict_and_never_adopted(route_db, monkeypatch):
    engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm([_route_host("froute-" + "9" * 32)])
    stage = _wire_service(monkeypatch)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0004",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert result["status"] == "conflict"
    assert "POST" not in fake_npm.calls
    assert fake_npm.hosts[0]["meta"]["appops_forge_route_id"] == "froute-" + "9" * 32


def test_get_reconciliation_audits_phase_change_once_and_skips_unchanged_write(route_db, monkeypatch):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm(create_error=RuntimeError("uncertain"))
    stage = _wire_service(monkeypatch)
    first = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-get-audit-0001",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )
    assert first["status"] == "outcome_unknown"
    fake_npm.create_error = None
    fake_npm.hosts = [_route_host(fake_npm.ownership_id)]
    audit_calls = []
    def audit_and_commit(session, **kwargs):
        audit_calls.append(kwargs)
        session.commit()
        return True

    monkeypatch.setattr(forge_route_stage, "_audit", audit_and_commit)

    reconciled = forge_route_stage.reconcile_forge_route(
        session,
        job_id=job.id,
        actor_identity="authentik:operator-42",
        npm=fake_npm,
    )
    assert reconciled["status"] == "host_staged_disabled"
    assert len(audit_calls) == 1
    assert audit_calls[0]["actor_identity"] == "authentik:operator-42"
    assert audit_calls[0]["decision"] == "allowed"
    assert audit_calls[0]["policy_id"] is None
    assert audit_calls[0]["result"]["routed"] is False
    assert audit_calls[0]["idempotency_hash"] == hashlib.sha256(
        b"route-stage-get-audit-0001"
    ).hexdigest()

    original_save = forge_route_stage._save_record
    writes = []

    def track_save(session, record):
        writes.append(record["phase"])
        return original_save(session, record)

    monkeypatch.setattr(forge_route_stage, "_save_record", track_save)
    polled = forge_route_stage.reconcile_forge_route(
        session,
        job_id=job.id,
        actor_identity="authentik:operator-42",
        npm=fake_npm,
    )
    assert polled["status"] == "host_staged_disabled"
    assert writes == []
    assert len(audit_calls) == 1


@pytest.mark.parametrize("error_message", ["timeout", "npm_api_error"])
def test_uncertain_post_replays_and_reconciles_with_get_only(route_db, monkeypatch, error_message):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm(create_error=RuntimeError(error_message))
    stage = _wire_service(monkeypatch)

    first = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0005",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )
    replay = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0005",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )
    other_key = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-other",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert first["status"] == "outcome_unknown"
    assert replay["status"] == "outcome_unknown"
    assert other_key["status"] == "conflict", other_key
    assert fake_npm.calls.count("POST") == 1
    assert fake_npm.calls[:4] == ["GET", "POST", "GET", "GET"]

    fake_npm.create_error = None
    fake_npm.hosts = [_route_host(fake_npm.ownership_id)]
    reconciled = forge_route_stage.reconcile_forge_route(
        session,
        job_id=job.id,
        actor_identity="authentik:owner",
        npm=fake_npm,
    )

    assert reconciled["status"] == "host_staged_disabled"
    assert fake_npm.calls.count("POST") == 1


def test_reconcile_refuses_changed_npm_endpoint_without_get(route_db, monkeypatch):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    original_npm = _FakeNpm(
        create_error=RuntimeError("timeout"), endpoint="https://npm.example/npm-a"
    )
    stage = _wire_service(monkeypatch)
    first = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-endpoint-bind-01",
        actor_identity="authentik:owner",
        npm=original_npm,
        portainer=_FakePortainer(),
    )
    assert first["status"] == "outcome_unknown"
    state, record = forge_route_stage._load_record(session, job.id)
    assert state == "present" and record is not None
    assert record["npmEndpointSha256"] == hashlib.sha256(
        b"https://npm.example/npm-a"
    ).hexdigest()
    assert "/npm-a" not in json.dumps(record)
    changed_npm = _FakeNpm(endpoint="https://npm.example/npm-b")

    reconciled = forge_route_stage.reconcile_forge_route(
        session,
        job_id=job.id,
        actor_identity="authentik:owner",
        npm=changed_npm,
    )

    assert first["status"] == "outcome_unknown"
    assert reconciled["status"] == "conflict"
    assert reconciled["message"] == "forge_route_endpoint_binding_changed"
    assert changed_npm.calls == []


def test_concurrent_same_key_requests_serialize_to_one_npm_post(route_db, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Lock

    from backend.app.services import forge_route_stage

    engine, session = route_db
    job = _job(session)
    job_id = job.id
    _allow_route_policy(session)
    fake_npm = _FakeNpm()
    stage = _wire_service(monkeypatch)
    route_lock = Lock()
    monkeypatch.setattr(forge_route_stage, "_forge_oidc_process_lock", lambda: route_lock)

    def call_stage():
        with Session(engine) as worker_session:
            return stage.stage_forge_route(
                worker_session,
                job_id=job_id,
                idempotency_key="route-stage-concurrent-0001",
                actor_identity="authentik:owner",
                npm=fake_npm,
                portainer=_FakePortainer(),
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _index: call_stage(), range(2)))

    assert [item["status"] for item in results] == [
        "host_staged_disabled",
        "host_staged_disabled",
    ]
    assert fake_npm.calls.count("POST") == 1


@pytest.mark.parametrize("conflicting_hosts", [
    lambda owner: [_route_host("froute-" + "9" * 32)],
    lambda owner: [_route_host(owner), _route_host(owner)],
])
def test_reconciliation_never_adopts_wrong_or_duplicate_ownership_marker(
    route_db, monkeypatch, conflicting_hosts
):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm(create_error=RuntimeError("timeout"))
    stage = _wire_service(monkeypatch)

    first = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-marker-conflict-01",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )
    assert first["status"] == "outcome_unknown"
    fake_npm.hosts = conflicting_hosts(fake_npm.ownership_id)

    reconciled = forge_route_stage.reconcile_forge_route(
        session,
        job_id=job.id,
        actor_identity="authentik:owner",
        npm=fake_npm,
    )

    assert reconciled["status"] == "conflict"
    assert fake_npm.calls.count("POST") == 1


def test_stage_refuses_string_boolean_or_enabled_host_readback(route_db, monkeypatch):
    engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    fake_npm = _FakeNpm(host_enabled="false")
    stage = _wire_service(monkeypatch)

    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-key-0006",
        actor_identity="authentik:owner",
        npm=fake_npm,
        portainer=_FakePortainer(),
    )

    assert result["status"] == "conflict"
    assert fake_npm.calls.count("POST") == 1
    assert fake_npm.hosts[0]["enabled"] == "false"


def test_readiness_binds_distinct_authenticated_controller_revision(route_db, monkeypatch):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    profile = forge_route_stage._verified_job(session, job.id)[1]
    readiness = _ready(job.id)

    identity = forge_route_stage._readiness_identity(readiness, job=job, profile=profile)

    assert identity is not None
    assert identity["revision"] == _REVISION
    assert identity["controllerArtifact"]["sourceRevision"] == _APP_OPS_REVISION
    assert identity["revision"] != identity["controllerArtifact"]["sourceRevision"]

    readiness["controllerArtifact"]["sourceRepository"] = "jens/itworx-forge"
    assert forge_route_stage._readiness_identity(readiness, job=job, profile=profile) is None


def test_record_validation_recomputes_readiness_identity_digest(route_db, monkeypatch):
    from backend.app.services import forge_route_stage

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    stage = _wire_service(monkeypatch)
    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-record-hash-01",
        actor_identity="authentik:owner",
        npm=_FakeNpm(),
        portainer=_FakePortainer(),
    )
    assert result["status"] == "host_staged_disabled"
    state, record = forge_route_stage._load_record(session, job.id)
    assert state == "present" and record is not None

    record["readinessIdentity"]["observedAt"] += 1
    assert forge_route_stage._record_valid(record, job.id) is False


def test_record_loader_rejects_duplicate_keys_and_noncanonical_json(route_db, monkeypatch):
    from backend.app.db.models import Secret
    from backend.app.services import forge_route_stage
    from backend.app.services.secret_store import get_secret

    _engine, session = route_db
    job = _job(session)
    _allow_route_policy(session)
    stage = _wire_service(monkeypatch)
    result = stage.stage_forge_route(
        session,
        job_id=job.id,
        idempotency_key="route-stage-record-json-01",
        actor_identity="authentik:owner",
        npm=_FakeNpm(),
        portainer=_FakePortainer(),
    )
    assert result["status"] == "host_staged_disabled"
    secret_ref = forge_route_stage._journal_secret_ref(job.id)
    assert session.get(Secret, secret_ref) is not None
    original_get_secret = get_secret(session, secret_ref, touch=False)
    assert original_get_secret is not None

    monkeypatch.setattr(forge_route_stage, "get_secret", lambda *_args, **_kwargs: original_get_secret[:-1] + ',"phase":"pending"}')
    assert forge_route_stage._load_record(session, job.id) == ("invalid", None)

    monkeypatch.setattr(forge_route_stage, "get_secret", lambda *_args, **_kwargs: " " + original_get_secret)
    assert forge_route_stage._load_record(session, job.id) == ("invalid", None)


def test_route_host_readback_requires_exact_false_trust_forwarded_proto():
    from backend.app.services.forge_route_stage import (
        _desired_state,
        _host_is_exact_disabled,
    )

    owner = "froute-" + "a" * 32
    desired = _desired_state(owner)
    assert desired["trust_forwarded_proto"] is False
    assert desired["locations"] == []
    record = {"desired": desired, "ownershipId": owner}
    host = _route_host(owner)

    assert _host_is_exact_disabled(host, record) is True
    for untrusted_value in (True, 0, "false", None):
        changed = dict(host)
        changed["trust_forwarded_proto"] = untrusted_value
        assert _host_is_exact_disabled(changed, record) is False

    missing = dict(host)
    missing.pop("trust_forwarded_proto")
    assert _host_is_exact_disabled(missing, record) is False
