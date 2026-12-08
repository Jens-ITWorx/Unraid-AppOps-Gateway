from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend.app.core.config import settings
from backend.app.services import repopulse_proxy_stage as stage


class _Npm:
    def __init__(self, *, valid_acl: bool = True) -> None:
        self.valid_acl = valid_acl
        self.calls: list[dict] = []

    def is_configured(self) -> bool:
        return True

    def validate_managed_access_list(self, access_list_id: int) -> dict:
        assert access_list_id == 1
        return {
            "success": self.valid_acl,
            "status": "verified" if self.valid_acl else "blocked",
            "accessListId": access_list_id,
        }

    def ensure_managed_proxy_host(self, **kwargs: object) -> dict:
        self.calls.append(kwargs)
        return {
            "success": True,
            "status": "created",
            "hostname": "repopulse.example.com",
            "hostId": 7,
        }


def _ready(monkeypatch: pytest.MonkeyPatch) -> None:
    intent_id = "rpa-" + "a" * 20
    monkeypatch.setattr(stage.journal, "_load", lambda _session: (object(), {"intentId": intent_id, "status": "in_progress"}))
    monkeypatch.setattr(
        stage.EnrollmentPlane,
        "get_trust_config",
        lambda _session: SimpleNamespace(
            controller_identity="unraid-controller",
            repopulse_proxy_access_list_id=1,
            autonomous_profiles=("repopulse-authenticated",),
            approved_networks=("itworx-mcp-hub-npm",),
            allowed_domain_suffixes=("example.com",),
        ),
    )
    monkeypatch.setattr(stage, "apply_stored_connector_settings", lambda *_args: None)
    monkeypatch.setitem(settings.apis, "NPM_IDENTITY", "operator@example.org")


def test_stages_only_reserved_fixed_authenticated_host(monkeypatch: pytest.MonkeyPatch) -> None:
    _ready(monkeypatch)
    npm = _Npm()
    result = stage.stage_repopulse_proxy_host(object(), connector=npm)
    assert result == {
        "status": "ready",
        "intentId": "rpa-" + "a" * 20,
        "hostname": "repopulse.example.com",
        "accessListId": 1,
        "hostId": 7,
    }
    assert npm.calls == [
        {
            "hostname": "repopulse.example.com",
            "forward_host": "repopulse",
            "forward_port": 8000,
            "certificate_mode": "managed",
            "force_ssl": True,
            "http2": True,
            "upload_limit_mb": 128,
            "read_timeout_seconds": 120,
            "ownership_id": "enr-" + "a" * 20,
            "access_list_id": 1,
        }
    ]


def test_rejects_unverified_access_list_before_host_mutation(monkeypatch: pytest.MonkeyPatch) -> None:
    _ready(monkeypatch)
    npm = _Npm(valid_acl=False)
    with pytest.raises(stage.RepoPulseProxyStageError, match="repopulse_access_list_unavailable"):
        stage.stage_repopulse_proxy_host(object(), connector=npm)
    assert npm.calls == []


def test_rejects_unreserved_intent_before_connector_mutation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stage.journal, "_load", lambda _session: (None, None))
    npm = _Npm()
    with pytest.raises(stage.RepoPulseProxyStageError, match="adoption_intent_unavailable"):
        stage.stage_repopulse_proxy_host(object(), connector=npm)
    assert npm.calls == []
