from __future__ import annotations

import copy
import importlib.util
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
BROKER = ROOT / "ops/gitea-deploy-broker"
REPOSITORY = "jens/unraid-appops-gateway"
REVISION = "c" * 40
SOURCE = "/srv/example/appdata/unraid-appops-gateway/source"


@pytest.fixture
def recovery(monkeypatch):
    monkeypatch.syspath_prepend(str(BROKER))
    if "fcntl" not in sys.modules:
        monkeypatch.setitem(sys.modules, "fcntl", SimpleNamespace(LOCK_EX=2, LOCK_UN=8, flock=lambda *_: None))
    spec = importlib.util.spec_from_file_location("staged_source_deploy_test", BROKER / "deploy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    pointer = {"revision": module.APPOPS_LEGACY_OLD_REVISION, "liveRecordSha256": "f" * 64}
    active = {"pointer": pointer, "live": {"containerId": "1" * 64,
              "runtimeFingerprint": "2" * 64, "sourceFingerprint": "3" * 64}}
    snapshot = {"revision": module.APPOPS_LEGACY_OLD_REVISION, "legacy_provenance": True,
                "receipt": {}, "appops_runtime_model": pointer, "appops_data_backup": {"safe": True}}
    metadata = {"builtAt": "2026-10-09T00:00:00.000Z"}
    payload = {"kind": "followup", "repository": REPOSITORY, "revision": REVISION,
               "phase": "source_staged", "expectedStateSha256": "4" * 64,
               "priorModelPointer": pointer, "priorSnapshot": snapshot, "registryFingerprint": "5" * 64,
               "preMutationRuntimeFingerprint": "2" * 64, "preMutationRuntimeSha256": "6" * 64,
               "sourceFingerprint": "3" * 64, "metadata": metadata}
    pending = {"sha256": "7" * 64, "payload": payload}
    identity = {"revision": module.APPOPS_LEGACY_OLD_REVISION, "containerId": "1" * 64,
                "runtimeFingerprint": "2" * 64, "runtimeCasSha256": "6" * 64}
    state = {"live_status": "healthy"}
    facts = {"stateSha": "4" * 64, "registry": "5" * 64, "source": "8" * 64,
             "postSource": "3" * 64, "active": active, "identity": identity}
    calls = []
    reader = SimpleNamespace(
        PROJECTS_PATH=Path("registry"),
        _self_upgrade_pending_model_transaction=lambda: pending,
        _self_upgrade_active_compose_model=lambda *_args, **_kwargs: facts["active"],
        _self_upgrade_verify_rollback_model=lambda *_: True,
        _self_upgrade_read_fixed_file=lambda *_args, **_kwargs: b"registry",
        _self_upgrade_secret=lambda: b"private-key",
        _self_upgrade_mac=lambda *_: facts["registry"],
        _self_upgrade_model_runtime_identity=lambda *_: facts["identity"],
        _self_upgrade_source_fingerprint=lambda *_: facts["source"],
        _self_upgrade_source_is_exact_legacy=lambda *_: facts["postSource"],
    )
    monkeypatch.setattr(module, "require_host_root", lambda: None)
    monkeypatch.setattr(module, "_appops_status_reader", lambda: reader)
    monkeypatch.setattr(module, "read_appops_state_preimage", lambda _: (state, b"state", facts["stateSha"]))
    monkeypatch.setattr(module, "validate_commit", lambda *_: REVISION)
    monkeypatch.setattr(module, "deployment_metadata", lambda *_args, **_kwargs: metadata)
    monkeypatch.setattr(module, "verify_appops_data_backup", lambda *_: calls.append("backup-verified"))
    monkeypatch.setattr(module, "_verify_appops_staged_source", lambda *_: calls.append("candidate-verified"))
    monkeypatch.setattr(module, "_appops_source_untracked_fingerprint", lambda *_: "9" * 64)
    monkeypatch.setattr(module, "tracked_files", lambda *_: [])
    monkeypatch.setattr(module, "write_source_metadata", lambda *_: None)
    monkeypatch.setattr(module, "sync_source", lambda _repo, _revision, _root, _slug, paths, **_kwargs: calls.append(("restore", copy.deepcopy(paths))))
    monkeypatch.setattr(module, "inspect_container", lambda _: {"Id": "1" * 64})
    monkeypatch.setattr(module, "_appops_update_model_transaction", lambda _project, phase, bindings: calls.append((phase, bindings)))
    project = {"slug": "unraid-appops-gateway", "source_dir": SOURCE, "clean_untracked_paths": ["backend"]}
    return module, project, pending, facts, calls, reader


def test_signed_staged_source_restores_without_runtime_or_state_writes(recovery):
    module, project, pending, _facts, calls, _reader = recovery
    _, fingerprint = module.inspect_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION)
    result = module.resume_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION, fingerprint)
    assert result["status"] == "source-restored"
    phases = [item[0] for item in calls if isinstance(item, tuple)]
    assert phases == ["rolling_back", "restore", "rolled_back"]
    restored = next(item[1] for item in calls if isinstance(item, tuple) and item[0] == "restore")
    assert restored == []
    assert project["clean_untracked_paths"] == ["backend"]
    assert calls[-1][1] == {"restoredLiveReference": pending["payload"]["priorModelPointer"]}


@pytest.mark.parametrize("drift", ["target", "kind", "revision", "phase", "imageSeal", "state", "registry",
                                 "container", "runtime", "runtimeCas", "priorModel", "sourceAuthority", "sourceUnsafe"])
def test_staged_source_recovery_rejects_drift_before_any_write(recovery, drift):
    module, project, pending, facts, calls, _reader = recovery
    payload = pending["payload"]
    if drift == "target":
        project["source_dir"] = "/other"
    elif drift in {"kind", "revision", "phase"}:
        payload[drift] = "foreign"
    elif drift == "imageSeal":
        payload["candidateImageId"] = "sha256:" + "a" * 64
    elif drift in {"state", "registry"}:
        facts["stateSha" if drift == "state" else "registry"] = "a" * 64
    elif drift in {"container", "runtime", "runtimeCas"}:
        facts["identity"][{"container": "containerId", "runtime": "runtimeFingerprint", "runtimeCas": "runtimeCasSha256"}[drift]] = "a" * 64
    elif drift == "priorModel":
        payload["priorModelPointer"] = {"foreign": True}
    elif drift == "sourceAuthority":
        payload["sourceFingerprint"] = "a" * 64
    else:
        facts["source"] = None
    with pytest.raises(module.DeployError):
        module.inspect_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION)
    assert not any(isinstance(item, tuple) for item in calls)


def test_source_rollback_requires_fresh_preflight(recovery):
    module, project, _pending, _facts, calls, _reader = recovery
    with pytest.raises(module.DeployError, match="preflight changed"):
        module.resume_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION, "0" * 64)
    assert not any(isinstance(item, tuple) for item in calls)


def test_source_rollback_never_seals_failed_source_restoration(recovery):
    module, project, _pending, facts, calls, _reader = recovery
    _, fingerprint = module.inspect_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION)
    facts["postSource"] = "0" * 64
    with pytest.raises(module.DeployError, match="signed unchanged preimage"):
        module.resume_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION, fingerprint)
    assert not any(isinstance(item, tuple) and item[0] == "rolled_back" for item in calls)


def test_source_rollback_reconciles_crash_after_exact_source_restore(recovery):
    module, project, pending, facts, calls, _reader = recovery
    pending["payload"].update(phase="rolling_back", failureCode="staged_source_restore", sourceRestoreIntent={"safe": True})
    facts["source"] = "3" * 64
    _, fingerprint = module.inspect_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION)
    module.resume_appops_staged_source_rollback(project, REPOSITORY, Path("git"), REVISION, fingerprint)
    assert "candidate-verified" not in calls
    assert [item[0] for item in calls if isinstance(item, tuple)] == ["restore", "rolled_back"]


def test_staged_source_verifier_rejects_edited_tracked_file_and_unknown_files(recovery, monkeypatch, tmp_path):
    _module, _project, _pending, _facts, _calls, _reader = recovery
    # Restore the real verifier instead of the orchestration fixture adapter.
    spec = importlib.util.spec_from_file_location("staged_source_real_verifier", BROKER / "deploy.py")
    real = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(real)
    source = tmp_path / "source"
    (source / ".gitea-deploy").mkdir(parents=True)
    (source / ".gitea-deploy/revision").write_text(REVISION + "\n")
    (source / ".gitea-deploy/tracked-files.txt").write_text("tracked.py\n")
    (source / "tracked.py").write_bytes(b"committed")
    def extract(_repo, _revision, target):
        (target / "tracked.py").write_bytes(b"committed")
    monkeypatch.setattr(real, "tracked_files", lambda *_: ["tracked.py"])
    monkeypatch.setattr(real, "extract_revision", extract)
    project = {"source_dir": str(source)}
    real._verify_appops_staged_source(Path("git"), project, REVISION)
    (source / "tracked.py").write_bytes(b"altered!!")
    with pytest.raises(real.DeployError, match="committed source changed"):
        real._verify_appops_staged_source(Path("git"), project, REVISION)
    (source / "tracked.py").write_bytes(b"committed")
    (source / "unknown.txt").write_bytes(b"foreign")
    with pytest.raises(real.DeployError, match="unknown file"):
        real._verify_appops_staged_source(Path("git"), project, REVISION)


def test_controller_promotion_holds_nonblocking_production_lock_before_stop():
    script = (ROOT / "scripts/upgrade_deployment_controller.sh").read_text()
    assert script.index('flock -n -x "$deployment_lock_fd"') < script.index('"${work}/${PREPARER_NAME}" prepare')
    assert script.index('flock -n -x "$deployment_lock_fd"') < script.index('"${work}/${PREPARER_NAME}" ensure')
    assert script.index('flock -n -x "$promotion_lock_fd"') < script.index('"${work}/${PREPARER_NAME}" ensure')
    assert script.index('flock -n -x "$deployment_lock_fd"') < script.index('stop --backup "$backup"')
    assert "production deployment is active; controller promotion refused" in script


@pytest.mark.skipif(os.name == "nt" or getattr(os, "geteuid", lambda: -1)() != 0,
                    reason="real controller manifest ownership requires root POSIX validation")
@pytest.mark.parametrize("interruption", ["after_delete", "during_extract", "between_manifests", "foreign_bytes", "foreign_file"])
def test_partial_own_source_restore_accepts_only_known_git_states(recovery, monkeypatch, tmp_path, interruption):
    module, _project, _pending, _facts, _calls, reader = recovery
    root = tmp_path / "source"
    root.mkdir()
    (root / ".gitea-deploy").mkdir()
    candidate = {"same.py": b"candidate contents", "candidate-only.py": b"candidate only"}
    old = {"same.py": b"old contents", "old-only.py": b"old only"}
    candidate_files, old_files = sorted(candidate), sorted(old)
    def files(_repo, revision):
        return candidate_files if revision == REVISION else old_files
    def extract(_repo, revision, target):
        for name, raw in (candidate if revision == REVISION else old).items():
            (target / name).write_bytes(raw)
            (target / name).chmod(0o644)
    monkeypatch.setattr(module, "tracked_files", files)
    monkeypatch.setattr(module, "extract_revision", extract)
    extract(Path("git"), REVISION, root)
    manifests = root / ".gitea-deploy"
    (manifests / "revision").write_text(REVISION + "\n")
    (manifests / "tracked-files.txt").write_text("\n".join(candidate_files) + "\n")
    for path in manifests.iterdir():
        path.chmod(0o644)
        os.chown(path, 100, 101)
    (root / "candidate-only.py").unlink()
    if interruption == "during_extract":
        (root / "same.py").write_bytes(b"old con")
    elif interruption == "between_manifests":
        (root / "same.py").write_bytes(old["same.py"])
        (root / "old-only.py").write_bytes(old["old-only.py"])
        (manifests / "tracked-files.txt").write_text("old-on")
    elif interruption == "foreign_bytes":
        (root / "same.py").write_bytes(b"foreign mutation")
    elif interruption == "foreign_file":
        (root / "extra.py").write_bytes(b"unknown")
    intent = {"trackedOwners": {name: [0, 0] for name in candidate_files}, "untrackedFingerprint": "9" * 64}
    args = (Path("git"), {"source_dir": str(root)}, REVISION, intent, reader, b"private-key")
    if interruption.startswith("foreign"):
        with pytest.raises(module.DeployError):
            module._verify_appops_partial_source_restore(*args)
    else:
        module._verify_appops_partial_source_restore(*args)


def test_partial_source_restore_rejects_untracked_secret_drift(recovery, monkeypatch):
    module, project, _pending, _facts, _calls, reader = recovery
    monkeypatch.setattr(module, "_appops_source_untracked_fingerprint", lambda *_: "a" * 64)
    with pytest.raises(module.DeployError, match="untracked files changed"):
        module._verify_appops_partial_source_restore(Path("git"), project, REVISION,
                                                     {"untrackedFingerprint": "9" * 64}, reader, b"private-key")
