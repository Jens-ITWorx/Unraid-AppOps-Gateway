from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine

from backend.app.services import user_access

_REAL_CURRENT_USER = user_access.current_user
_JOB_ID = "forge-install-" + "a" * 64
_PATH = f"/api/deployments/forge-bootstrap/first-install/{_JOB_ID}/route"


@pytest.fixture
def forge_route_operator_client(tmp_path, monkeypatch: pytest.MonkeyPatch):
    from backend.app.core.config import settings
    from backend.app.db import session as db_session
    from backend.app.db.init_db import init_db
    from backend.app.main import app

    engine = create_engine(
        f"sqlite:///{tmp_path / 'forge-route-api.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(db_session, "engine", engine)
    monkeypatch.setenv("APPOPS_REQUIRE_OPERATOR_AUTH", "false")
    monkeypatch.setattr(settings, "operator_proxy_auth_enabled", False)
    monkeypatch.setattr(settings, "auth_admin_subjects", ["authentik:owner"], raising=False)
    monkeypatch.setattr(settings, "auth_admin_emails", [], raising=False)
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    monkeypatch.setattr(user_access, "current_user", _REAL_CURRENT_USER)
    SQLModel.metadata.create_all(engine)
    init_db()
    client = TestClient(app, client=("198.18.10.20", 42000))
    yield client
    engine.dispose()


def _sign_in(client: TestClient, subject: str) -> None:
    from backend.app.db import session as db_session
    from backend.app.services.user_access import issue_session, provision_user

    with Session(db_session.engine) as session:
        user = provision_user(
            session,
            "authentik",
            "https://auth.example/application/o/appops/",
            {"sub": subject, "email": f"{subject}@example.test"},
        )
        cookie = issue_session(session, user)
    client.cookies.set("appops_user_session", cookie)


def _safe_result(status="host_staged_disabled"):
    staged = status == "host_staged_disabled"
    return {
        "success": staged,
        "status": status,
        "message": "forge_route_host_staged_disabled_not_routed" if staged else "forge_route_operation_not_found",
        "target": "itworx-forge",
        "jobId": _JOB_ID,
        "hostname": "forge.example.com",
        "upstream": "http://itworx-forge:8080",
        "routeState": "host_staged_disabled" if staged else "not_routed",
        "routed": False,
    }


def test_route_post_requires_operator_csrf_strict_empty_body_and_bounded_key(
    forge_route_operator_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
):
    from backend.app.services import forge_route_stage

    calls = []
    monkeypatch.setattr(
        forge_route_stage,
        "stage_forge_route",
        lambda session, **kwargs: calls.append((session, kwargs)) or _safe_result(),
    )

    unauthenticated = forge_route_operator_client.post(
        _PATH,
        headers={"Idempotency-Key": "forge-route-api-0001"},
        content=b"",
    )
    assert unauthenticated.status_code == 401

    _sign_in(forge_route_operator_client, "owner")
    missing_csrf = forge_route_operator_client.post(
        _PATH,
        headers={"Idempotency-Key": "forge-route-api-0001"},
        content=b"",
    )
    assert missing_csrf.status_code == 403
    assert calls == []

    invalid_body = forge_route_operator_client.post(
        _PATH,
        headers={
            "X-AppOps-Session-CSRF": "1",
            "Idempotency-Key": "forge-route-api-0001",
        },
        json={},
    )
    assert invalid_body.status_code == 400

    invalid_key = forge_route_operator_client.post(
        _PATH,
        headers={
            "X-AppOps-Session-CSRF": "1",
            "Idempotency-Key": "bad key",
        },
        content=b"",
    )
    assert invalid_key.status_code == 400

    oversized_key = forge_route_operator_client.post(
        _PATH,
        headers={
            "X-AppOps-Session-CSRF": "1",
            "Idempotency-Key": "x" * 129,
        },
        content=b"",
    )
    assert oversized_key.status_code == 400

    duplicate_key = forge_route_operator_client.post(
        _PATH,
        headers=[
            ("X-AppOps-Session-CSRF", "1"),
            ("Idempotency-Key", "forge-route-api-duplicate-01"),
            ("Idempotency-Key", "forge-route-api-duplicate-02"),
        ],
        content=b"",
    )
    assert duplicate_key.status_code == 400
    assert calls == []

    accepted = forge_route_operator_client.post(
        _PATH,
        headers={
            "X-AppOps-Session-CSRF": "1",
            "Idempotency-Key": "forge-route-api-0001",
        },
        content=b"",
    )
    assert accepted.status_code == 200
    assert accepted.json() == _safe_result()
    assert len(calls) == 1
    assert calls[0][1] == {
        "job_id": _JOB_ID,
        "idempotency_key": "forge-route-api-0001",
        "actor_identity": "authentik:owner",
    }


def test_route_post_denies_read_only_user_before_service(
    forge_route_operator_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
):
    from backend.app.services import forge_route_stage

    monkeypatch.setattr(
        forge_route_stage,
        "stage_forge_route",
        lambda *_args, **_kwargs: pytest.fail("read-only user must not reach the executor"),
    )
    _sign_in(forge_route_operator_client, "reader")

    denied = forge_route_operator_client.post(
        _PATH,
        headers={
            "X-AppOps-Session-CSRF": "1",
            "Idempotency-Key": "forge-route-api-0002",
        },
        content=b"",
    )

    assert denied.status_code == 403


def test_route_get_is_authenticated_and_delegates_only_safe_reconcile(
    forge_route_operator_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
):
    from backend.app.services import forge_route_stage

    calls = []
    monkeypatch.setattr(
        forge_route_stage,
        "reconcile_forge_route",
        lambda session, **kwargs: calls.append((session, kwargs)) or _safe_result("not_found"),
    )

    unauthenticated = forge_route_operator_client.get(_PATH)
    assert unauthenticated.status_code == 401

    _sign_in(forge_route_operator_client, "reader")
    response = forge_route_operator_client.get(_PATH)
    assert response.status_code == 200
    assert response.json() == _safe_result("not_found")
    assert len(calls) == 1
    assert calls[0][1] == {"job_id": _JOB_ID, "actor_identity": "authentik:reader"}

    invalid_body = forge_route_operator_client.request("GET", _PATH, content=b"unexpected")
    assert invalid_body.status_code == 400
    assert len(calls) == 1


def test_empty_request_body_guard_rejects_first_nonempty_stream_chunk():
    import asyncio

    from fastapi import HTTPException
    from starlette.requests import Request

    from backend.app.api.routes_deployments import _require_empty_forge_route_request

    receive_calls = []

    async def receive():
        receive_calls.append(True)
        if len(receive_calls) == 1:
            return {"type": "http.request", "body": b"x", "more_body": True}
        return {"type": "http.request", "body": b"oversized remainder", "more_body": False}

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": _PATH,
            "raw_path": _PATH.encode(),
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
            "scheme": "http",
        },
        receive,
    )

    with pytest.raises(HTTPException) as error:
        asyncio.run(_require_empty_forge_route_request(request))

    assert error.value.status_code == 400
    assert len(receive_calls) == 1
