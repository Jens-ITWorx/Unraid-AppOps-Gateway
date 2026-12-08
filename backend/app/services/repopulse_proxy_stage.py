"""Operator-only staging of the single authenticated RepoPulse NPM route."""

from __future__ import annotations

import json
import re

from sqlmodel import Session

from ..connectors.nginx_proxy_manager import NginxProxyManagerConnector
from ..core.config import settings
from ..db.session import engine
from . import repopulse_adoption_journal as journal
from .enrollment_plane import EnrollmentPlane
from .setup_service import apply_stored_connector_settings


class RepoPulseProxyStageError(ValueError):
    """Fixed, non-secret staging failure."""


def _need(condition: bool, reason: str) -> None:
    if not condition:
        raise RepoPulseProxyStageError(reason)


def stage_repopulse_proxy_host(
    session: Session, *, connector: NginxProxyManagerConnector | None = None
) -> dict[str, object]:
    """Create or verify only the reserved RepoPulse host and ACL1 contract."""
    row, intent = journal._load(session)
    _need(row is not None and isinstance(intent, dict), "adoption_intent_unavailable")
    intent_id = intent.get("intentId")
    _need(
        isinstance(intent_id, str)
        and re.fullmatch(r"rpa-[0-9a-f]{20}", intent_id) is not None
        and intent.get("status") == "in_progress",
        "adoption_intent_unavailable",
    )
    trust = EnrollmentPlane.get_trust_config(session)
    _need(
        trust is not None
        and trust.controller_identity == "unraid-controller"
        and trust.repopulse_proxy_access_list_id == 1
        and "repopulse-authenticated" in trust.autonomous_profiles
        and "itworx-mcp-hub-npm" in trust.approved_networks
        and "example.com" in trust.allowed_domain_suffixes,
        "repopulse_trust_boundary_mismatch",
    )
    apply_stored_connector_settings(session, {"nginx_proxy_manager"})
    identity = settings.apis.get("NPM_IDENTITY")
    _need(
        isinstance(identity, str)
        and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", identity) is not None,
        "certificate_automation_unavailable",
    )
    settings.apis["NPM_LETSENCRYPT_EMAIL"] = identity
    npm = connector or NginxProxyManagerConnector()
    _need(npm.is_configured(), "npm_connector_unavailable")
    acl = npm.validate_managed_access_list(1)
    _need(
        isinstance(acl, dict)
        and acl.get("success") is True
        and acl.get("status") == "verified"
        and acl.get("accessListId") == 1,
        "repopulse_access_list_unavailable",
    )
    ownership_id = f"enr-{intent_id[4:]}"
    result = npm.ensure_managed_proxy_host(
        hostname="repopulse.example.com",
        forward_host="repopulse",
        forward_port=8000,
        certificate_mode="managed",
        force_ssl=True,
        http2=True,
        upload_limit_mb=128,
        read_timeout_seconds=120,
        ownership_id=ownership_id,
        access_list_id=1,
    )
    _need(
        isinstance(result, dict)
        and result.get("success") is True
        and result.get("status") in {"created", "already_managed"}
        and result.get("hostname") == "repopulse.example.com",
        "repopulse_proxy_host_unavailable",
    )
    return {
        "status": "ready",
        "intentId": intent_id,
        "hostname": "repopulse.example.com",
        "accessListId": 1,
        "hostId": result.get("hostId"),
    }


def main() -> int:
    import sys

    if len(sys.argv) != 1:
        print('{"status":"blocked","reason":"invalid_invocation"}')
        return 2
    try:
        with Session(engine) as session:
            result = stage_repopulse_proxy_host(session)
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except Exception:  # noqa: BLE001 - connector failures can include sensitive response text.
        print('{"status":"blocked","reason":"repopulse_proxy_stage_unavailable"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
