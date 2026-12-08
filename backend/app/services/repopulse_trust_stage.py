"""One-time fixed AppOps trust staging for the RepoPulse controller route."""

from __future__ import annotations

import json
import ssl
import sys
import urllib.request

from sqlmodel import Session

from ..db.session import engine
from ..schemas.enrollment import EnrollmentTrustConfigV1
from .deployment_broker import DeploymentBrokerClient
from .enrollment_plane import EnrollmentPlane
from .secret_store import get_secret, has_secret, secret_storage_status

_BROKER_URL = "https://203.0.113.1:1300"
_CA_FILE = "/data/controller-ca.pem"
_BOOTSTRAP_REF = "ENROLLMENT_BOOTSTRAP"


def _need(condition: bool) -> None:
    if not condition:
        raise ValueError("repopulse_trust_not_ready")


def stage(
    session: Session, *, broker: DeploymentBrokerClient | None = None
) -> dict[str, str]:
    """Write only the exact reviewed trust document after TLS and secrets pass."""
    client = broker or DeploymentBrokerClient()
    _need(
        client.base_url == _BROKER_URL
        and client.verify_tls is True
        and client.ca_file == _CA_FILE
        and client.configuration_error() is None
    )
    _need(secret_storage_status().get("productionReady") is True)
    bootstrap = get_secret(session, _BOOTSTRAP_REF, touch=False)
    _need(isinstance(bootstrap, str) and 32 <= len(bootstrap) <= 256)
    _need(has_secret(session, "REPOPULSE_GITEA_TOKEN"))
    context = ssl.create_default_context(cafile=_CA_FILE)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
    )
    with opener.open(_BROKER_URL + "/health", timeout=8) as response:
        _need(response.status == 200)
        body = response.read(4097)
    _need(len(body) <= 4096)
    health = json.loads(body)
    _need(isinstance(health, dict) and health.get("status") == "ok")

    expected = EnrollmentTrustConfigV1(
        controller_identity="unraid-controller",
        bootstrap_secret_ref=_BOOTSTRAP_REF,
        approved_networks=("itworx-mcp-hub-npm",),
        allowed_domain_suffixes=("example.com",),
        autonomous_profiles=("repopulse-authenticated",),
        repopulse_proxy_access_list_id=1,
    )
    existing = EnrollmentPlane.get_trust_config(session)
    if existing is not None:
        _need(existing == expected)
        return {
            "status": "already_configured",
            "controllerIdentity": "unraid-controller",
        }
    result = EnrollmentPlane.set_trust_config(session, expected)
    _need(
        result.get("status") == "ready"
        and result.get("bootstrapSecretConfigured") is True
    )
    return {"status": "configured", "controllerIdentity": "unraid-controller"}


def main() -> int:
    if len(sys.argv) != 1:
        print('{"status":"blocked","reason":"invalid_invocation"}')
        return 2
    try:
        with Session(engine) as session:
            result = stage(session)
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except Exception:  # noqa: BLE001 - never expose TLS or secret-store details.
        print('{"status":"blocked","reason":"repopulse_trust_unavailable"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
