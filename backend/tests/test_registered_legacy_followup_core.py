from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_TEST_PATH = ROOT / "backend" / "tests" / "test_registered_legacy_runtime.py"
_runtime_spec = importlib.util.spec_from_file_location(
    "registered_legacy_followup_runtime_support", RUNTIME_TEST_PATH,
)
assert _runtime_spec and _runtime_spec.loader
runtime_support = importlib.util.module_from_spec(_runtime_spec)
_runtime_spec.loader.exec_module(runtime_support)

REPOSITORY = runtime_support.REPOSITORY
REQUEST_ID = runtime_support.REQUEST_ID
TARGET_SHA = runtime_support.TARGET_SHA
KEY = runtime_support.KEY
CONTAINER_NAME = runtime_support.CONTAINER_NAME
CAPTURED_VALUE = "gpt-6-luna"
FOLLOWUP_SHA = "f" * 40
RETRY_SHA = "9" * 40
FOLLOWUP_IMAGE = "sha256:" + "d" * 64


def _validation_api(revision: str, run_id: int):
    def api_json(path, *, query):
        if path == f"/repos/{REPOSITORY}/branches/main":
            return {"protected": True, "commit": {"id": revision}}
        if path == f"/repos/{REPOSITORY}/actions/runs":
            return {
                "total_count": 1,
                "workflow_runs": [{
                    "id": run_id,
                    "run_number": run_id + 10,
                    "run_attempt": 1,
                    "event": "push",
                    "head_sha": revision,
                    "head_branch": "main",
                    "path": "managed-validation.yml@refs/heads/main",
                    "created_at": "2026-10-07T12:00:00Z",
                    "status": "completed",
                    "conclusion": "success",
                    "repository": {"full_name": REPOSITORY},
                    "head_repository": {"full_name": REPOSITORY},
                    "pull_requests": [],
                }],
            }
        if path == f"/repos/{REPOSITORY}/actions/runs/{run_id}/jobs":
            return {
                "total_count": 1,
                "jobs": [{
                    "id": run_id + 100,
                    "name": "full",
                    "run_id": run_id,
                    "run_attempt": 1,
                    "head_sha": revision,
                    "head_branch": "main",
                    "status": "completed",
                    "conclusion": "success",
                }],
            }
        raise AssertionError(f"unexpected fixed validation request: {path} {query}")
    return api_json


def _persist_state(state_root: Path, state: dict) -> None:
    raw = (json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (state_root / "quiz-monitor.json").write_bytes(raw)


def _initial_active_case(tmp_path: Path, monkeypatch, *, capture: bool):
    module = runtime_support._load_module()
    source = tmp_path / "quiz-source"
    source.mkdir()
    (source / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    project = runtime_support._project(source)
    model = runtime_support._compose_model()
    if capture:
        model["services"]["quiz-server"]["environment"][
            "KNOWLEDGE_OPTIMIZER_MODEL"
        ] = "gpt-5.5"
    boundary = runtime_support._DockerComposeBoundary(module, project, model)
    if capture:
        boundary.live["Config"]["Env"].append(
            f"KNOWLEDGE_OPTIMIZER_MODEL={CAPTURED_VALUE}"
        )
    boundary.install(monkeypatch)
    runtime, registry, _read_state, state_bytes, unknown_snapshot = (
        runtime_support._adopt_with_production_runtime(
            module, boundary, project, tmp_path, monkeypatch,
            capture_runtime_environment=capture,
        )
    )
    live, deployed = runtime_support._candidate_deployment(
        module, runtime, boundary, project, registry, state_bytes, tmp_path,
        use_signed_overlay=capture,
    )
    live_containers = copy.deepcopy(deployed["live_artifacts"]["containers"])
    standard_receipt = {
        "schema": "gitea-deploy-receipt.v1",
        "repository": REPOSITORY,
        "revision": TARGET_SHA,
        "containers": live_containers,
    }
    state = {
        "schema_version": 3,
        "repository": REPOSITORY,
        "slug": "quiz-monitor",
        "compose_project": "quiz-monitor",
        "revision": TARGET_SHA,
        "live_revision": TARGET_SHA,
        "live_status": "healthy",
        "live_legacy_provenance": False,
        "live_artifacts": copy.deepcopy(deployed["live_artifacts"]),
        "live_receipt": standard_receipt,
        "rollback_snapshot": copy.deepcopy(unknown_snapshot),
        "status": "success",
    }
    _persist_state(tmp_path, state)
    assert live["revision"] == TARGET_SHA
    return module, runtime, boundary, project, model, registry, state, unknown_snapshot


def _prepare_followup_candidate(module, runtime, boundary, project, state_root,
                                revision: str, run_id: int):
    state = json.loads((state_root / "quiz-monitor.json").read_text(encoding="utf-8"))
    prepared = module.prepare_followup_deployment(
        REPOSITORY, project, revision, state,
        api_json=_validation_api(revision, run_id),
        receipt_key=KEY, state_root=state_root, runtime=runtime,
    )
    request_id = prepared["requestId"]
    project_bound = dict(project)
    project_bound.update({
        "_registered_legacy_request_id": request_id,
        "_registered_legacy_repository": REPOSITORY,
    })
    source_model = copy.deepcopy(boundary.model)
    # The current model is the live overlay; the next protected source carries
    # the original declared model value, while the signed overlay restores the
    # captured runtime value.
    origin_request_id = prepared["originUnknownSnapshot"]["registered_legacy"]["requestId"]
    origin_paths = module._paths(state_root, "quiz-monitor", origin_request_id)
    origin_baseline, origin_private, _ = module._baseline_payload(
        REPOSITORY, "quiz-monitor", origin_request_id, origin_paths, KEY,
    )
    origin_capture = module._capture_binding(origin_baseline, origin_private, project)
    if origin_capture is not None:
        source_model["services"]["quiz-server"]["environment"][
            "KNOWLEDGE_OPTIMIZER_MODEL"
        ] = "gpt-5.5"
    module.prepare_build_configuration(
        REPOSITORY, project_bound, request_id, revision, source_model, {},
        {
            "APPOPS_SOURCE_REVISION": revision,
            "APPOPS_SOURCE_REPOSITORY": REPOSITORY,
            "APPOPS_SOURCE_TREE": "d" * 40,
            "APPOPS_BUILD_ID": f"test-build-{run_id}",
            "APPOPS_BUILD_DATE": "2026-10-07T12:00:00Z",
        },
        receipt_key=KEY, state_root=state_root,
    )
    overlay_path = module.validated_compose_overlay(
        project_bound, receipt_key=KEY, state_root=state_root, repository=REPOSITORY,
    )
    assert overlay_path is not None
    overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
    if origin_capture is not None:
        assert overlay["services"]["quiz-server"]["environment"][
            "KNOWLEDGE_OPTIMIZER_MODEL"
        ] == CAPTURED_VALUE
    boundary.model = runtime_support._compose_config_resolve_escaped(overlay)
    boundary.images["quiz-monitor:latest"] = {
        "Id": FOLLOWUP_IMAGE,
        "Config": {
            "Labels": {
                "org.opencontainers.image.revision": revision,
                "org.opencontainers.image.source": REPOSITORY,
            },
            "Cmd": list(runtime_support.QUIZ_IMAGE_CMD),
            "Entrypoint": None,
            "WorkingDir": "/app",
        },
    }
    boundary.images[FOLLOWUP_IMAGE] = copy.deepcopy(boundary.images["quiz-monitor:latest"])
    module.prepare_candidate_deployment(
        REPOSITORY, project_bound, request_id, revision,
        receipt_key=KEY, state_root=state_root, runtime=runtime,
    )
    module.verify_candidate_pre_mutation(
        REPOSITORY, project_bound, request_id, revision,
        receipt_key=KEY, state_root=state_root, runtime=runtime,
        api_json=_validation_api(revision, run_id),
    )
    boundary.live = runtime_support._container(
        image_id=FOLLOWUP_IMAGE, container_id="9" * 64,
        hostname="followup-generated-hostname", config_hash="followup-config",
    )
    boundary.live["Config"]["Image"] = "quiz-monitor:latest"
    if origin_capture is not None:
        boundary.live["Config"]["Env"].append(
            f"KNOWLEDGE_OPTIMIZER_MODEL={CAPTURED_VALUE}"
        )
    module.record_candidate_runtime(
        REPOSITORY, project_bound, request_id, revision,
        receipt_key=KEY, state_root=state_root, runtime=runtime,
    )
    containers = {
        CONTAINER_NAME: {"container_id": "9" * 64, "image_id": FOLLOWUP_IMAGE}
    }
    receipt = {
        "schema": "gitea-deploy-receipt.v1", "repository": REPOSITORY,
        "revision": revision, "containers": copy.deepcopy(containers),
    }
    live_binding = module.record_live_runtime(
        REPOSITORY, project_bound, request_id, revision, receipt,
        receipt_key=KEY, state_root=state_root, runtime=runtime,
    )
    state = {
        "schema_version": 3, "repository": REPOSITORY,
        "slug": "quiz-monitor", "compose_project": "quiz-monitor",
        "revision": revision, "live_revision": revision,
        "live_status": "healthy", "live_legacy_provenance": False,
        "live_artifacts": {
            "registered_legacy": {"requestId": request_id, "revision": revision, **live_binding},
            "containers": containers,
        },
        "live_receipt": receipt,
        "rollback_snapshot": prepared["rollbackSnapshot"],
        "status": "success",
    }
    _persist_state(state_root, state)
    return prepared, project_bound, state, origin_capture


def test_captured_runtime_survives_followup_known_restore_retry_and_unknown_fallback(
    tmp_path, monkeypatch
):
    module, runtime, boundary, project, _source_model, _registry, initial_state, _unknown = (
        _initial_active_case(tmp_path, monkeypatch, capture=True)
    )
    original_lineage = module.active_lineage(
        REPOSITORY, project, initial_state,
        receipt_key=KEY, state_root=tmp_path, runtime=runtime,
    )
    assert original_lineage["capturedEnvironmentKeys"] == [
        "quiz-server/KNOWLEDGE_OPTIMIZER_MODEL",
    ]
    first, _first_project, first_state, _capture = _prepare_followup_candidate(
        module, runtime, boundary, project, tmp_path, FOLLOWUP_SHA, 31,
    )
    assert first["originUnknownSnapshot"]["revision"] == "unknown"
    active = module.active_lineage(
        REPOSITORY, project, first_state,
        receipt_key=KEY, state_root=tmp_path, runtime=runtime,
    )
    assert active["requestId"] == first["requestId"]
    assert active["capturedEnvironmentKeys"] == original_lineage["capturedEnvironmentKeys"]

    restored_source_model = copy.deepcopy(boundary.model)

    def restore_source(revision):
        assert revision == TARGET_SHA
        original_overlay_project = dict(project)
        original_overlay_project.update({
            "_registered_legacy_request_id": REQUEST_ID,
            "_registered_legacy_repository": REPOSITORY,
        })
        original_overlay = module.validated_compose_overlay(
            original_overlay_project, receipt_key=KEY, state_root=tmp_path,
            repository=REPOSITORY,
        )
        assert original_overlay is not None
        boundary.model = runtime_support._compose_config_resolve_escaped(
            json.loads(original_overlay.read_text(encoding="utf-8"))
        )

    original_docker_run = module._ProductionRuntime._run

    def restore_exact_image(command, *, cwd=None, timeout=45, env=None):
        result = original_docker_run(command, cwd=cwd, timeout=timeout, env=env)
        if (command[:3] == ["docker", "compose", "--project-name"]
                and command[-1:] == ["--force-recreate"]):
            rollback_file = Path(command[command.index("--file") + 1])
            restore_model = json.loads(rollback_file.read_text(encoding="utf-8"))
            image_ref = restore_model["services"]["quiz-server"]["image"]
            boundary.live["Image"] = boundary.images[image_ref]["Id"]
        return result

    monkeypatch.setattr(module._ProductionRuntime, "_run", staticmethod(restore_exact_image))
    first_state_bytes = (tmp_path / "quiz-monitor.json").read_bytes()
    followup_rollback_payload = {
        "repository": REPOSITORY,
        "requestId": first["requestId"],
        "revision": FOLLOWUP_SHA,
        "expectedStateSha256": module._state_digest(first_state_bytes),
    }
    accepted_followup_rollback = module.accept_rollback(
        followup_rollback_payload, registry={REPOSITORY: project},
        receipt_key=KEY, state_root=tmp_path,
    )
    assert accepted_followup_rollback["status"] == "rollback_pending"
    verified_known_restores = []

    def verify_known_restore(restored):
        assert restored["revision"] == TARGET_SHA
        assert restored["legacy_provenance"] is False
        assert restored["runtimeReceipt"]["runtimeReceiptKind"] == "restored"
        assert (tmp_path / "quiz-monitor.json").read_bytes() == first_state_bytes
        verified_known_restores.append(restored["runtimeReceipt"]["runtimeReceiptSha256"])

    completed_followup_rollback = module.rollback(
        followup_rollback_payload, registry={REPOSITORY: project}, runtime=runtime,
        receipt_key=KEY, state_root=tmp_path,
        restore_source=restore_source, verify_restored=verify_known_restore,
    )
    assert completed_followup_rollback["status"] == "rolled-back"
    assert len(verified_known_restores) == 1
    restored_state = json.loads((tmp_path / "quiz-monitor.json").read_text(encoding="utf-8"))
    followup_rollback_path = module._paths(
        tmp_path, project["slug"], first["requestId"],
    )["rollback"]
    terminal_followup_rollback = followup_rollback_path.read_bytes()
    assert json.loads(terminal_followup_rollback)["status"] == "rolled-back"
    assert "KNOWLEDGE_OPTIMIZER_MODEL=gpt-6-luna" in boundary.live["Config"]["Env"]

    restored_lineage = module.active_lineage(
        REPOSITORY, project, restored_state,
        receipt_key=KEY, state_root=tmp_path, runtime=runtime,
    )
    assert restored_lineage["revision"] == TARGET_SHA
    assert restored_lineage["runtimeReceiptKind"] == "restored"
    assert restored_lineage["rollbackSnapshot"]["revision"] == "unknown"

    retry = module.prepare_followup_deployment(
        REPOSITORY, project, RETRY_SHA, restored_state,
        api_json=_validation_api(RETRY_SHA, 41),
        receipt_key=KEY, state_root=tmp_path, runtime=runtime,
    )
    assert retry["requestId"] != first["requestId"]
    assert retry["originUnknownSnapshot"] == restored_lineage["originUnknownSnapshot"]
    assert retry["rollbackSnapshot"]["revision"] == TARGET_SHA
    assert restored_source_model["services"]["quiz-server"]["environment"][
        "KNOWLEDGE_OPTIMIZER_MODEL"
    ] == CAPTURED_VALUE

    _rollback_state, current_raw = module.read_registered_state(
        REPOSITORY, project, state_root=tmp_path,
    )
    assert current_raw is not None
    rollback_payload = {
        "repository": REPOSITORY,
        "requestId": REQUEST_ID,
        "revision": TARGET_SHA,
        "expectedStateSha256": module._state_digest(current_raw),
    }
    accepted = module.accept_rollback(
        rollback_payload, registry={REPOSITORY: project},
        receipt_key=KEY, state_root=tmp_path,
    )
    assert accepted["status"] == "rollback_pending"
    completed = module.rollback(
        rollback_payload, registry={REPOSITORY: project}, runtime=runtime,
        receipt_key=KEY, state_root=tmp_path,
        restore_source=restore_source, verify_restored=verify_known_restore,
    )
    assert completed["status"] == "rolled-back"
    final_state = json.loads((tmp_path / "quiz-monitor.json").read_text(encoding="utf-8"))
    assert final_state["live_revision"] == "unknown"
    assert final_state["live_status"] == "unknown"
    assert final_state["live_legacy_provenance"] is True
    assert final_state["live_receipt"] == {}
    assert boundary.live["Image"] == runtime_support.BASELINE_IMAGE
    assert f"KNOWLEDGE_OPTIMIZER_MODEL={CAPTURED_VALUE}" in boundary.live["Config"]["Env"]
    assert followup_rollback_path.read_bytes() == terminal_followup_rollback


def test_non_capture_registered_lineage_remains_strict_and_can_follow_up(
    tmp_path, monkeypatch
):
    module, runtime, _boundary, project, _source_model, _registry, state, _unknown = (
        _initial_active_case(tmp_path, monkeypatch, capture=False)
    )
    active = module.active_lineage(
        REPOSITORY, project, state,
        receipt_key=KEY, state_root=tmp_path, runtime=runtime,
    )
    assert active["capturedEnvironmentKeys"] == []
    prepared = module.prepare_followup_deployment(
        REPOSITORY, project, FOLLOWUP_SHA, state,
        api_json=_validation_api(FOLLOWUP_SHA, 31),
        receipt_key=KEY, state_root=tmp_path, runtime=runtime,
    )
    assert prepared["status"] == "followup-ready"
    assert prepared["rollbackSnapshot"]["legacy_provenance"] is False
