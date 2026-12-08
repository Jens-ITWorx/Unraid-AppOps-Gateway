from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend.app.services import repopulse_trust_stage as stage


class _Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit: int) -> bytes:
        return b'{"status":"ok"}'


class _Opener:
    def open(self, url: str, *, timeout: int):
        assert url == "https://203.0.113.1:1300/health"
        assert timeout == 8
        return _Response()


def _ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        stage, "secret_storage_status", lambda: {"productionReady": True}
    )
    monkeypatch.setattr(stage, "get_secret", lambda *_args, **_kwargs: "x" * 64)
    monkeypatch.setattr(stage, "has_secret", lambda *_args: True)
    monkeypatch.setattr(stage.ssl, "create_default_context", lambda *, cafile: object())
    monkeypatch.setattr(stage.urllib.request, "build_opener", lambda *_args: _Opener())


def test_stages_exact_trust_once_after_tls_and_secret_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ready(monkeypatch)
    state: dict = {}
    monkeypatch.setattr(
        stage.EnrollmentPlane, "get_trust_config", lambda _session: state.get("trust")
    )

    def save(_session, trust):
        state["trust"] = trust
        return {"status": "ready", "bootstrapSecretConfigured": True}

    monkeypatch.setattr(stage.EnrollmentPlane, "set_trust_config", save)
    broker = SimpleNamespace(
        base_url="https://203.0.113.1:1300",
        verify_tls=True,
        ca_file="/data/controller-ca.pem",
        configuration_error=lambda: None,
    )
    assert stage.stage(object(), broker=broker) == {
        "status": "configured",
        "controllerIdentity": "unraid-controller",
    }
    assert state["trust"].repopulse_proxy_access_list_id == 1
    assert stage.stage(object(), broker=broker)["status"] == "already_configured"


def test_rejects_wrong_broker_before_trust_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ready(monkeypatch)
    monkeypatch.setattr(
        stage.EnrollmentPlane,
        "set_trust_config",
        lambda *_args: pytest.fail("trust must not be written"),
    )
    broker = SimpleNamespace(
        base_url="http://127.0.0.1:1299",
        verify_tls=False,
        ca_file=None,
        configuration_error=lambda: None,
    )
    with pytest.raises(ValueError, match="repopulse_trust_not_ready"):
        stage.stage(object(), broker=broker)
