from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any
from uuid import uuid4

from sqlmodel import Session, select

from ..connectors.nginx_proxy_manager import (
    NginxProxyManagerConnector,
    _NpmForgeRoutePermissionDenied,
)
from ..connectors.portainer import PortainerConnector
from ..db.models import DeploymentJob, Policy, Secret
from ..schemas.forge_bootstrap_apply import ForgeBootstrapApplyV1
from ..schemas.forge_route_stage import ForgeRouteStageResultV1
from ..schemas.forge_runtime_readiness import ForgeRuntimeReadinessResultV1
from .audit_logger import log_event
from .forge_bootstrap_apply import (
    ForgeBootstrapApplyService,
    _classify_controller_result,
    _sha256,
)
from .forge_oidc_provisioning import _forge_oidc_process_lock
from .policy_engine import evaluate_policy
from .secret_store import get_secret, secret_storage_status, set_secret

_ACTION = "forge.route.stage"
_TARGET = "itworx-forge"
_REPOSITORY = "jens/itworx-forge"
_JOB_ID = re.compile(r"^forge-install-[0-9a-f]{64}$")
_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_OWNERSHIP_ID = re.compile(r"^froute-[0-9a-f]{32}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ROUTE_HOST = "forge.example.com"
_ROUTE_NETWORK = "itworx-mcp-hub-npm"
_ROUTE_UPSTREAM = "http://itworx-forge:8080"
_INTENT_VERSION = "itworx.forge-route-stage-intent/v1"
_INTENT_PHASES = {"pending", "outcome_unknown", "host_staged_disabled", "aborted_before_post"}
_READINESS_SERVICES = ("api", "dashboard", "itworx-forge", "postgres", "worker")


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate journal key")
        value[key] = item
    return value


def _reject_json_constant(_constant: str) -> Any:
    raise ValueError("invalid journal number")


def _readiness_is_fresh(identity: dict[str, Any]) -> bool:
    observed_at = identity.get("observedAt")
    if type(observed_at) is not int:
        return False
    now = int(time.time())
    return now - 30 <= observed_at <= now + 5


def _journal_secret_ref(job_id: str) -> str:
    # set_secret normalizes reference names to uppercase before persistence.
    return ("FORGE_ROUTE_STAGE_" + hashlib.sha256(job_id.encode("ascii")).hexdigest()).upper()


def _secret_store_ready() -> bool:
    try:
        status = secret_storage_status()
    except Exception:  # noqa: BLE001 - secret-store diagnostics never enter route results.
        return False
    return isinstance(status, dict) and status.get("productionReady") is True


def _exact_route_policy_allowed(session: Session) -> str | None:
    rows = session.exec(select(Policy).where(Policy.action == _ACTION)).all()
    if len(rows) != 1:
        return None
    policy = rows[0]
    if (
        policy.target != _TARGET
        or policy.manual != "allowed"
        or policy.voice != "blocked"
        or policy.risk != "critical"
    ):
        return None
    decision = evaluate_policy(session, _ACTION, _TARGET, "manual")
    if (
        decision.get("decision") != "allowed"
        or decision.get("scope_decision") != "allowed"
        or decision.get("policy_id") != policy.id
    ):
        return None
    return policy.id


def _result(job_id: str, status: str, message: str) -> dict[str, Any]:
    staged = status == "host_staged_disabled"
    return ForgeRouteStageResultV1.model_validate(
        {
            "success": staged,
            "status": status,
            "message": message,
            "target": _TARGET,
            "jobId": job_id,
            "hostname": _ROUTE_HOST,
            "upstream": _ROUTE_UPSTREAM,
            "routeState": "host_staged_disabled" if staged else "not_routed",
            "routed": False,
        }
    ).model_dump(mode="json", by_alias=True)


def _audit(
    session: Session,
    *,
    actor_identity: str,
    decision: str,
    policy_id: str | None,
    result: dict[str, Any],
    idempotency_hash: str,
) -> bool:
    try:
        log_event(
            session,
            source="manual",
            identity=actor_identity,
            action_id=_ACTION,
            target=_TARGET,
            target_type="forge_route_stage",
            risk="critical",
            policy_decision=decision,
            reason=result["message"],
            result=result["status"],
            after_state={
                "status": result["status"],
                "routeState": result["routeState"],
                "routed": False,
            },
            redacted_metadata={
                "policyId": policy_id,
                "idempotencyKeySha256": idempotency_hash,
            },
        )
    except Exception:  # noqa: BLE001 - audit/DB failures never expose held connector data.
        try:
            session.rollback()
        except Exception:  # noqa: BLE001 - keep DB details out of the response.
            pass
        return False
    return True


def _verified_job(session: Session, job_id: str) -> tuple[DeploymentJob, ForgeBootstrapApplyV1] | None:
    if _JOB_ID.fullmatch(job_id) is None:
        return None
    try:
        job = session.get(DeploymentJob, job_id)
        if (
            job is None
            or job.application_id != _TARGET
            or job.repository != _REPOSITORY
            or job.status != "deployed"
            or job.stage not in {"controller_deployed", "resume_controller_deployed"}
            or job.completed_at is None
            or not isinstance(job.broker_request_id, str)
            or _SHA256.fullmatch(job.broker_request_id) is None
            or not isinstance(job.plan_json, dict)
            or _sha256(job.plan_json) != job.plan_sha256
        ):
            return None
        profile = ForgeBootstrapApplyV1.model_validate(job.plan_json)
        preflight_receipt = job.preflight_json
        if (
            job.revision != profile.revision
            or not isinstance(preflight_receipt, dict)
            or set(preflight_receipt) != {"apiVersion", "jobId", "sha256"}
            or preflight_receipt
            != {
                "apiVersion": "itworx.forge-bootstrap-preflight/v1",
                "jobId": profile.preflight_job_id,
                "sha256": profile.preflight_sha256,
            }
        ):
            return None
        evidence = job.evidence_json
        if (
            not isinstance(evidence, dict)
            or set(evidence) != {"profile", "controller"}
            or evidence.get("profile") != "forge-first-install"
        ):
            return None
        historical_status, _stage, _summary, _safe_evidence = _classify_controller_result(
            evidence.get("controller"),
            request_id=job.broker_request_id,
            profile=profile,
        )
        if historical_status != "deployed":
            return None
        return job, profile
    except Exception:  # noqa: BLE001 - invalid stored job data is a fixed denial.
        return None


def _readiness_identity(
    value: object,
    *,
    job: DeploymentJob,
    profile: ForgeBootstrapApplyV1,
) -> dict[str, Any] | None:
    try:
        readiness = ForgeRuntimeReadinessResultV1.model_validate(value)
    except Exception:  # noqa: BLE001 - the current readiness projection is untrusted input.
        return None
    now = int(time.time())
    artifact = readiness.controller_artifact
    if (
        readiness.status != "ready"
        or readiness.target != _TARGET
        or readiness.job_id != job.id
        or readiness.revision != profile.revision
        or readiness.workspace_image_digest != profile.workspace_image_digest
        or readiness.frontdoor_image_digest != profile.frontdoor_image_digest
        or type(readiness.observed_at) is not int
        or readiness.observed_at < now - 30
        or readiness.observed_at > now + 5
        or readiness.migration_completed is not True
        or readiness.health.status != "healthy"
        or tuple(item.name for item in readiness.health.services) != _READINESS_SERVICES
        or any(item.status != "healthy" for item in readiness.health.services)
        or artifact is None
        or artifact.source_repository != "jens/unraid-appops-gateway"
        or not re.fullmatch(r"[0-9a-f]{40}", artifact.source_revision)
        or not re.fullmatch(r"[0-9a-f]{40}", artifact.source_tree)
        or not _SHA256.fullmatch(artifact.artifact_sha256)
    ):
        return None
    identity = {
        "jobId": job.id,
        "observedAt": readiness.observed_at,
        "revision": profile.revision,
        "workspaceImageDigest": profile.workspace_image_digest,
        "frontdoorImageDigest": profile.frontdoor_image_digest,
        "migrationCompleted": True,
        "healthServices": list(_READINESS_SERVICES),
        "controllerArtifact": {
            "sourceRepository": artifact.source_repository,
            "sourceRevision": artifact.source_revision,
            "sourceTree": artifact.source_tree,
            "artifactSha256": artifact.artifact_sha256,
        },
    }
    return {"sha256": hashlib.sha256(_canonical_json(identity)).hexdigest(), **identity}


def _network_ready(value: object) -> bool:
    return bool(
        isinstance(value, dict)
        and set(value) == {"status", "network", "npmAttached", "frontdoorAttached"}
        and value.get("status") == "ready"
        and value.get("network") == _ROUTE_NETWORK
        and value.get("npmAttached") is True
        and value.get("frontdoorAttached") is True
    )


def _forge_route_npm_session(npm: NginxProxyManagerConnector) -> Any | None:
    """Require the connector's fixed route-only HTTPS transport contract."""
    factory = getattr(npm, "forge_route_session", None)
    if not callable(factory):
        return None
    try:
        route_session = factory()
    except Exception:  # noqa: BLE001 - connector configuration is private.
        return None
    endpoint_sha256 = getattr(route_session, "endpoint_sha256", None)
    if (
        getattr(route_session, "verified_tls", None) is not True
        or not isinstance(endpoint_sha256, str)
        or _SHA256.fullmatch(endpoint_sha256) is None
    ):
        return None
    return route_session


def _desired_state(ownership_id: str) -> dict[str, Any]:
    return {
        "domain_names": [_ROUTE_HOST],
        "forward_scheme": "http",
        "forward_host": "itworx-forge",
        "forward_port": 8080,
        "access_list_id": 0,
        "certificate_id": 0,
        "enabled": False,
        "ssl_forced": False,
        "http2_support": False,
        "hsts_enabled": False,
        "hsts_subdomains": False,
        "caching_enabled": False,
        "block_exploits": True,
        "allow_websocket_upgrade": False,
        "trust_forwarded_proto": False,
        "locations": [],
        "meta": {"appops_forge_route_id": ownership_id},
        "advanced_config": "",
    }


def _build_record(
    *,
    job: DeploymentJob,
    profile: ForgeBootstrapApplyV1,
    preflight_receipt: dict[str, Any],
    idempotency_hash: str,
    readiness: dict[str, Any],
    ownership_id: str,
    npm_endpoint_sha256: str,
) -> dict[str, Any]:
    return {
        "apiVersion": _INTENT_VERSION,
        "jobId": job.id,
        "idempotencyKeySha256": idempotency_hash,
        "npmEndpointSha256": npm_endpoint_sha256,
        "ownershipId": ownership_id,
        "phase": "pending",
        "target": _TARGET,
        "repository": _REPOSITORY,
        "revision": profile.revision,
        "workspaceImageDigest": profile.workspace_image_digest,
        "frontdoorImageDigest": profile.frontdoor_image_digest,
        "preflightReceiptSha256": preflight_receipt["sha256"],
        "readinessIdentity": readiness,
        "desired": _desired_state(ownership_id),
    }


def _record_valid(value: object, job_id: str) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "apiVersion",
        "jobId",
        "idempotencyKeySha256",
        "npmEndpointSha256",
        "ownershipId",
        "phase",
        "target",
        "repository",
        "revision",
        "workspaceImageDigest",
        "frontdoorImageDigest",
        "preflightReceiptSha256",
        "readinessIdentity",
        "desired",
    }:
        return False
    owner = value.get("ownershipId")
    identity = value.get("readinessIdentity")
    if (
        value.get("apiVersion") != _INTENT_VERSION
        or value.get("jobId") != job_id
        or not isinstance(value.get("idempotencyKeySha256"), str)
        or _SHA256.fullmatch(value["idempotencyKeySha256"]) is None
        or not isinstance(value.get("npmEndpointSha256"), str)
        or _SHA256.fullmatch(value["npmEndpointSha256"]) is None
        or not isinstance(owner, str)
        or _OWNERSHIP_ID.fullmatch(owner) is None
        or value.get("phase") not in _INTENT_PHASES
        or value.get("target") != _TARGET
        or value.get("repository") != _REPOSITORY
        or not isinstance(value.get("revision"), str)
        or re.fullmatch(r"[0-9a-f]{40}", value["revision"]) is None
        or not isinstance(value.get("workspaceImageDigest"), str)
        or _DIGEST.fullmatch(value["workspaceImageDigest"]) is None
        or not isinstance(value.get("frontdoorImageDigest"), str)
        or _DIGEST.fullmatch(value["frontdoorImageDigest"]) is None
        or not isinstance(value.get("preflightReceiptSha256"), str)
        or _SHA256.fullmatch(value["preflightReceiptSha256"]) is None
        or not isinstance(identity, dict)
        or set(identity)
        != {
            "sha256",
            "jobId",
            "observedAt",
            "revision",
            "workspaceImageDigest",
            "frontdoorImageDigest",
            "migrationCompleted",
            "healthServices",
            "controllerArtifact",
        }
        or not isinstance(identity.get("sha256"), str)
        or _SHA256.fullmatch(identity["sha256"]) is None
        or identity.get("jobId") != job_id
        or type(identity.get("observedAt")) is not int
        or identity.get("revision") != value.get("revision")
        or identity.get("workspaceImageDigest") != value.get("workspaceImageDigest")
        or identity.get("frontdoorImageDigest") != value.get("frontdoorImageDigest")
        or identity.get("migrationCompleted") is not True
        or identity.get("healthServices") != list(_READINESS_SERVICES)
        or not isinstance(identity.get("controllerArtifact"), dict)
        or not isinstance(value.get("desired"), dict)
        or value["desired"] != _desired_state(owner)
    ):
        return False
    if hashlib.sha256(
        _canonical_json({key: item for key, item in identity.items() if key != "sha256"})
    ).hexdigest() != identity["sha256"]:
        return False
    artifact = identity["controllerArtifact"]
    return bool(
        set(artifact)
        == {"sourceRepository", "sourceRevision", "sourceTree", "artifactSha256"}
        and artifact.get("sourceRepository") == "jens/unraid-appops-gateway"
        and isinstance(artifact.get("sourceRevision"), str)
        and re.fullmatch(r"[0-9a-f]{40}", artifact["sourceRevision"]) is not None
        and isinstance(artifact.get("sourceTree"), str)
        and re.fullmatch(r"[0-9a-f]{40}", artifact["sourceTree"])
        and isinstance(artifact.get("artifactSha256"), str)
        and _SHA256.fullmatch(artifact["artifactSha256"]) is not None
    )


def _load_record(session: Session, job_id: str) -> tuple[str, dict[str, Any] | None]:
    secret_ref = _journal_secret_ref(job_id)
    row = session.get(Secret, secret_ref)
    if row is None:
        return "missing", None
    raw = get_secret(session, secret_ref, touch=False)
    if not isinstance(raw, str) or len(raw) > 16_384:
        return "invalid", None
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (TypeError, ValueError):
        return "invalid", None
    if (
        not isinstance(value, dict)
        or _canonical_json(value).decode("utf-8") != raw
        or not _record_valid(value, job_id)
    ):
        return "invalid", None
    return "present", value


def _save_record(session: Session, record: dict[str, Any], *, commit: bool = True) -> bool:
    try:
        if not _record_valid(record, record.get("jobId", "")):
            return False
        set_secret(
            session,
            _journal_secret_ref(record["jobId"]),
            _canonical_json(record).decode("utf-8"),
            used_by=[_ACTION],
            metadata={"kind": "encrypted_forge_route_stage_intent"},
            commit=commit,
        )
        return True
    except Exception:  # noqa: BLE001 - secret-store/database errors remain fixed failures.
        try:
            session.rollback()
        except Exception:  # noqa: BLE001
            pass
        return False


def _normalized_domain(value: object) -> str | None:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 254
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        return None
    domain = value[:-1] if value.endswith(".") else value
    if not domain or domain.endswith("."):
        return None
    wildcard = domain.startswith("*.")
    if "*" in domain and not wildcard:
        return None
    suffix = domain[2:] if wildcard else domain
    try:
        ascii_domain = suffix.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = ascii_domain.split(".")
    if (
        not ascii_domain
        or len(ascii_domain) > 253
        or any(not label or len(label) > 63 or _DOMAIN_LABEL.fullmatch(label) is None for label in labels)
    ):
        return None
    return f"*.{ascii_domain}" if wildcard else ascii_domain


def _domain_matches(value: str) -> bool:
    normalized = _normalized_domain(value)
    if normalized == _ROUTE_HOST:
        return True
    if normalized is not None and normalized.startswith("*."):
        suffix = normalized[2:]
        # Treat any ancestor wildcard as a possible NPM match, including broad
        # patterns such as *.tech, so route creation fails closed on overlap.
        return _ROUTE_HOST.endswith(f".{suffix}")
    return False


def _inventory_matches(value: object) -> tuple[str, list[dict[str, Any]]]:
    if not isinstance(value, list):
        return "unknown", []
    matches: list[dict[str, Any]] = []
    for host in value:
        if not isinstance(host, dict):
            return "unknown", []
        domains = host.get("domain_names")
        if not isinstance(domains, list) or any(_normalized_domain(domain) is None for domain in domains):
            return "unknown", []
        if any(_domain_matches(domain) for domain in domains):
            matches.append(host)
    return "ok", matches


def _host_is_exact_disabled(host: dict[str, Any], record: dict[str, Any]) -> bool:
    expected = record["desired"]
    for field in (
        "forward_scheme",
        "forward_host",
        "advanced_config",
    ):
        if type(host.get(field)) is not str or host[field] != expected[field]:
            return False
    for field in (
        "forward_port",
        "access_list_id",
        "certificate_id",
    ):
        if type(host.get(field)) is not int or host[field] != expected[field]:
            return False
    for field in (
        "enabled",
        "ssl_forced",
        "http2_support",
        "hsts_enabled",
        "hsts_subdomains",
        "caching_enabled",
        "block_exploits",
        "allow_websocket_upgrade",
        "trust_forwarded_proto",
    ):
        if type(host.get(field)) is not bool or host[field] is not expected[field]:
            return False
    host_id = host.get("id")
    if type(host_id) is not int or host_id < 1:
        return False
    meta = host.get("meta")
    return bool(
        host.get("domain_names") == [_ROUTE_HOST]
        and isinstance(meta, dict)
        and meta.get("appops_forge_route_id") == record["ownershipId"]
        and type(host.get("locations")) is list
        and host["locations"] == []
    )


def _inspect_inventory(value: object, record: dict[str, Any] | None) -> str:
    status, matches = _inventory_matches(value)
    if status != "ok":
        return "unknown"
    if len(matches) > 1:
        return "conflict"
    if not matches:
        return "missing"
    if record is None:
        return "conflict"
    host = matches[0]
    meta = host.get("meta")
    if not isinstance(meta, dict) or meta.get("appops_forge_route_id") != record["ownershipId"]:
        return "conflict"
    return "staged" if _host_is_exact_disabled(host, record) else "conflict"


def _reconcile_locked(
    session: Session,
    *,
    job_id: str,
    record: dict[str, Any],
    npm: NginxProxyManagerConnector,
    defer_phase_write: bool = False,
) -> dict[str, Any]:
    endpoint_sha256 = getattr(npm, "endpoint_sha256", None)
    if (
        getattr(npm, "verified_tls", None) is not True
        or not isinstance(endpoint_sha256, str)
        or _SHA256.fullmatch(endpoint_sha256) is None
    ):
        return _result(job_id, "outcome_unknown", "forge_route_reconcile_unavailable")
    if endpoint_sha256 != record.get("npmEndpointSha256"):
        return _result(job_id, "conflict", "forge_route_endpoint_binding_changed")
    try:
        hosts = npm.list_forge_route_hosts()
    except Exception:  # noqa: BLE001 - do not expose NPM responses, URLs or credentials.
        return _result(job_id, "outcome_unknown", "forge_route_reconcile_unavailable")
    state = _inspect_inventory(hosts, record)
    if state == "staged":
        if record.get("phase") != "host_staged_disabled":
            record["phase"] = "host_staged_disabled"
            if not defer_phase_write and not _save_record(session, record):
                return _result(job_id, "outcome_unknown", "forge_route_journal_update_failed")
        return _result(job_id, "host_staged_disabled", "forge_route_host_staged_disabled_not_routed")
    if state == "conflict":
        return _result(job_id, "conflict", "forge_route_ownership_or_state_conflict")
    if state == "missing" and record.get("phase") == "aborted_before_post":
        return _result(job_id, "blocked", "forge_route_policy_changed_before_mutation")
    return _result(job_id, "outcome_unknown", "forge_route_host_state_unconfirmed")


def stage_forge_route(
    session: Session,
    *,
    job_id: str,
    idempotency_key: str,
    actor_identity: str,
    npm: NginxProxyManagerConnector | None = None,
    portainer: PortainerConnector | None = None,
) -> dict[str, Any]:
    """Stage one disabled, fixed Forge host after current readiness is proven."""
    normalized_key = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
    idempotency_hash = hashlib.sha256(normalized_key.encode("utf-8")).hexdigest()
    actor = actor_identity.strip() if isinstance(actor_identity, str) else ""
    connector = npm or NginxProxyManagerConnector()
    network_reader = portainer or PortainerConnector()
    policy_id: str | None = None
    decision = "blocked"
    mutation_attempted = False
    outcome = _result(job_id, "blocked", "forge_route_stage_requirements_not_met")
    try:
        if _JOB_ID.fullmatch(job_id) is None or _IDEMPOTENCY.fullmatch(normalized_key) is None or not actor:
            outcome = _result(job_id, "blocked", "forge_route_request_invalid")
        else:
            with _forge_oidc_process_lock():
                policy_id = _exact_route_policy_allowed(session)
                if policy_id is None:
                    outcome = _result(job_id, "blocked", "forge_route_exact_manual_policy_required")
                else:
                    decision = "allowed"
                    record_state, record = _load_record(session, job_id)
                    if record_state == "invalid":
                        outcome = _result(job_id, "conflict", "forge_route_journal_invalid")
                    elif record_state == "present" and record is not None:
                        if record["idempotencyKeySha256"] != idempotency_hash:
                            outcome = _result(job_id, "conflict", "forge_route_job_already_claimed")
                        else:
                            route_npm = _forge_route_npm_session(connector)
                            if route_npm is None:
                                outcome = _result(job_id, "outcome_unknown", "forge_route_reconcile_unavailable")
                            else:
                                outcome = _reconcile_locked(
                                    session, job_id=job_id, record=record, npm=route_npm
                                )
                    else:
                        verified = _verified_job(session, job_id)
                        if verified is None:
                            outcome = _result(job_id, "blocked", "forge_route_successful_job_required")
                        elif not _secret_store_ready():
                            outcome = _result(job_id, "blocked", "forge_route_encrypted_journal_required")
                        else:
                            job, profile = verified
                            route_npm = _forge_route_npm_session(connector)
                            if route_npm is None:
                                outcome = _result(job_id, "blocked", "forge_route_verified_npm_tls_required")
                            else:
                                try:
                                    initial_hosts = route_npm.list_forge_route_hosts()
                                except _NpmForgeRoutePermissionDenied:
                                    outcome = _result(
                                        job_id,
                                        "blocked",
                                        "forge_route_npm_permission_required",
                                    )
                                except Exception:  # noqa: BLE001 - no connector diagnostics escape.
                                    outcome = _result(job_id, "failed", "forge_route_npm_read_unavailable")
                                else:
                                    inventory_state, matches = _inventory_matches(initial_hosts)
                                    if inventory_state != "ok":
                                        outcome = _result(job_id, "failed", "forge_route_npm_inventory_invalid")
                                    elif matches:
                                        outcome = _result(job_id, "conflict", "forge_route_existing_host_conflict")
                                    elif not _network_ready(network_reader.forge_route_network_readiness()):
                                        outcome = _result(job_id, "blocked", "forge_route_shared_network_not_ready")
                                    else:
                                        readiness_value = ForgeBootstrapApplyService().current_readiness(
                                            session, job_id
                                        )
                                        readiness = _readiness_identity(
                                            readiness_value, job=job, profile=profile
                                        )
                                        if readiness is None:
                                            outcome = _result(job_id, "blocked", "forge_route_current_readiness_required")
                                        else:
                                            # Last authorization check occurs in the existing Forge lock,
                                            # after fresh readiness and immediately before the journal/POST.
                                            if _exact_route_policy_allowed(session) != policy_id:
                                                outcome = _result(job_id, "blocked", "forge_route_exact_manual_policy_required")
                                            else:
                                                ownership_id = "froute-" + uuid4().hex
                                                record = _build_record(
                                                    job=job,
                                                    profile=profile,
                                                    preflight_receipt=job.preflight_json,
                                                    idempotency_hash=idempotency_hash,
                                                    readiness=readiness,
                                                    ownership_id=ownership_id,
                                                    npm_endpoint_sha256=route_npm.endpoint_sha256,
                                                )
                                                if not _save_record(session, record):
                                                    outcome = _result(job_id, "failed", "forge_route_journal_persist_failed")
                                                elif _exact_route_policy_allowed(session) != policy_id:
                                                    record["phase"] = "aborted_before_post"
                                                    _save_record(session, record)
                                                    outcome = _result(job_id, "blocked", "forge_route_exact_manual_policy_required")
                                                elif not _readiness_is_fresh(record["readinessIdentity"]):
                                                    record["phase"] = "aborted_before_post"
                                                    _save_record(session, record)
                                                    outcome = _result(job_id, "blocked", "forge_route_current_readiness_expired")
                                                else:
                                                    mutation_attempted = True
                                                    try:
                                                        route_npm.create_forge_disabled_proxy_host(ownership_id)
                                                    except _NpmForgeRoutePermissionDenied:
                                                        mutation_attempted = False
                                                        record["phase"] = "aborted_before_post"
                                                        if _save_record(session, record):
                                                            outcome = _result(
                                                                job_id,
                                                                "blocked",
                                                                "forge_route_npm_permission_required",
                                                            )
                                                        else:
                                                            outcome = _result(
                                                                job_id,
                                                                "outcome_unknown",
                                                                "forge_route_journal_update_failed",
                                                            )
                                                    except Exception:  # noqa: BLE001 - a failed POST is ambiguous.
                                                        record["phase"] = "outcome_unknown"
                                                        _save_record(session, record)
                                                    if mutation_attempted:
                                                        outcome = _reconcile_locked(
                                                            session,
                                                            job_id=job_id,
                                                            record=record,
                                                            npm=route_npm,
                                                        )
    except Exception:  # noqa: BLE001 - no lock, connector, or DB detail reaches the caller.
        outcome = _result(
            job_id,
            "outcome_unknown" if mutation_attempted else "failed",
            "forge_route_operation_unavailable",
        )

    if not _audit(
        session,
        actor_identity=actor or "manual",
        decision=decision,
        policy_id=policy_id,
        result=outcome,
        idempotency_hash=idempotency_hash,
    ):
        return _result(
            job_id,
            "outcome_unknown" if mutation_attempted else "failed",
            "forge_route_audit_persist_failed",
        )
    return outcome


def reconcile_forge_route(
    session: Session,
    *,
    job_id: str,
    actor_identity: str,
    npm: NginxProxyManagerConnector | None = None,
) -> dict[str, Any]:
    """Read back the fixed host for an existing operation; this function never POSTs."""
    connector = npm or NginxProxyManagerConnector()
    actor = actor_identity.strip() if isinstance(actor_identity, str) else ""
    if _JOB_ID.fullmatch(job_id) is None:
        return _result(job_id, "not_found", "forge_route_operation_not_found")
    if not actor:
        return _result(job_id, "failed", "forge_route_reconcile_unavailable")
    try:
        with _forge_oidc_process_lock():
            state, record = _load_record(session, job_id)
            if state == "missing":
                return _result(job_id, "not_found", "forge_route_operation_not_found")
            if state != "present" or record is None:
                return _result(job_id, "outcome_unknown", "forge_route_journal_invalid")
            route_npm = _forge_route_npm_session(connector)
            if route_npm is None:
                return _result(job_id, "outcome_unknown", "forge_route_reconcile_unavailable")
            previous_phase = record["phase"]
            result = _reconcile_locked(
                session,
                job_id=job_id,
                record=record,
                npm=route_npm,
                defer_phase_write=True,
            )
            if result["status"] == "host_staged_disabled" and previous_phase != record["phase"]:
                if not _save_record(session, record, commit=False):
                    return _result(job_id, "outcome_unknown", "forge_route_journal_update_failed")
                if not _audit(
                    session,
                    actor_identity=actor,
                    decision="allowed",
                    policy_id=None,
                    result=result,
                    idempotency_hash=record["idempotencyKeySha256"],
                ):
                    return _result(job_id, "outcome_unknown", "forge_route_audit_persist_failed")
            return result
    except Exception:  # noqa: BLE001 - status remains safe when stores/connectors fail.
        return _result(job_id, "outcome_unknown", "forge_route_reconcile_unavailable")
