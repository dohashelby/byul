"""Read the bounded SGLang log projection recorded by a sealed OBS-09 EVD."""

from guard.models import DataOrigin, ExecStatus, Kind, sha256_hex
from guard.runtime.bounded import strict_json

from .catalog import RELEASES

_LIMIT = 512 * 1024


def _artifact(store, evidence, name):
    matches = [artifact for artifact in evidence.artifacts if artifact.name == name]
    if not matches:
        return None
    artifact, = matches
    with (store.root / artifact.path).open("rb") as stream:
        raw = stream.read(_LIMIT + 1)
    if len(raw) > _LIMIT or len(raw) != artifact.bytes or sha256_hex(raw) != artifact.sha256:
        raise ValueError("SGLANG_OBS09_ARCHIVE_ARTIFACT_CHANGED")
    return raw


def review_evidence(store, ref):
    if ref.kind != Kind.EVD:
        raise ValueError("SGLANG_OBS09_EVIDENCE_REQUIRED")
    evidence = store.resolve(ref)
    environment = store.resolve(evidence.environment)
    if (evidence.check_id != "OBS-09" or environment.engine.name != "sglang"
            or environment.engine.version not in RELEASES.values()):
        raise ValueError("SGLANG_OBS09_ARCHIVE_SCOPE_INVALID")
    raw = _artifact(store, evidence, "log-integrity-candidate.json")
    if raw is None:
        return _review_published_archive(store, evidence, ref, environment.engine.version)
    report = strict_json(raw, limit=_LIMIT)
    if (type(report) is not dict or report.get("profile") != "candidate-json-handler-log-integrity/1"
            or report.get("environment_sha256") != evidence.environment.sha256
            or report.get("whole_check_complete") is not False):
        raise ValueError("SGLANG_OBS09_ARCHIVE_PROJECTION_INVALID")
    capture = report.get("capture") or {}
    display = _artifact(store, evidence, "log-integrity-candidate.html")
    display_sha = sha256_hex(display) if display is not None else None
    reported_display = report.get("saved_display_sha256")
    if reported_display is not None and reported_display != display_sha:
        raise ValueError("SGLANG_OBS09_ARCHIVE_DISPLAY_BINDING_CHANGED")
    display_bound = (display_sha is not None and reported_display == display_sha
                     and report.get("saved_display_verified") is True)
    return {
        "schema": "guard-sglang-obs09-archive-review/1",
        "evidence": ref.model_dump(mode="json"), "version": environment.engine.version,
        "source_projection_sha256": sha256_hex(raw), "display_artifact_sha256": display_sha,
        "source_execution_status": evidence.execution.status.value,
        "normal_observations_only": report.get("normal_observations_only") is True,
        "recorded_cri_window_complete": capture.get("cri_window_complete") is True,
        "recorded_capture_source_complete": capture.get("source_complete") is True,
        "display_artifact_bound_to_projection": display_bound,
        "new_live_observation": False, "whole_scope_complete": False,
    }


def _review_published_archive(store, evidence, ref, version):
    from .obs09_archive import _ARTIFACT, _REASON

    raw = _artifact(store, evidence, _ARTIFACT)
    if raw is None:
        raise ValueError("SGLANG_OBS09_ARCHIVE_PROJECTION_MISSING")
    value = strict_json(raw, limit=_LIMIT)
    if (type(value) is not dict or value.get("schema") != "guard-sglang-obs09-chain-review/1"
            or value.get("check_id") != "OBS-09" or value.get("version") != version
            or value.get("sealed_plan_selection_matched") is not True
            or value.get("source_runtime_authenticated") is not False
            or value.get("whole_scope_complete") is not False
            or evidence.data_origin != DataOrigin.EXAMPLE or evidence.execution.status != ExecStatus.ABORTED
            or evidence.execution.abort_reason != _REASON):
        raise ValueError("SGLANG_OBS09_ARCHIVE_PROJECTION_INVALID")
    return {"schema": "guard-sglang-obs09-published-archive-review/1",
            "evidence": ref.model_dump(mode="json"), "version": version,
            "attempt_id": evidence.execution.attempt_id, "source_projection_sha256": sha256_hex(raw),
            "source_execution_status": ExecStatus.ABORTED.value, "archive": value,
            "new_live_observation": False, "whole_scope_complete": False}
