"""supply_boot on a release whose installed-source contract is declared absent (2026-12-13).

The stock-campaign admission of an engine release (`EngineProvider.engine_record_absence`,
executor `supply_boot`) may declare that no installed-source contract is reviewed for some
supply checks: the engine log lines and their call sites, the trace points, the installed file
pins or the plugin entry-point groups the ordinary observation reads. When the provider also
returns no such contract, the check's executor takes only its engine-neutral Kubernetes reads
and finishes with an explicit gap code:

- the owned engine Pod's container start and Ready transition, read before and after;
- the hashed target's fixed startup log prefix, re-read byte for byte when the target carries one.

No engine log line is interpreted, every challenge step stays not attempted, nothing is
observed about the engine's own supply handling and the evidence origin stays DECLARED at most.
A failed read is still ABORTED with its own code. Without a declaration (every vLLM release)
the executors keep their reviewed path unchanged.
"""
from __future__ import annotations

from pathlib import Path

from guard.models import DataOrigin, ExecStatus, ORIGIN_STRENGTH, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError
from .base import DraftArtifact, EvidenceDraft

EXECUTOR = "supply_boot"
PROFILE = "declared-supply-source-absence/1"
GAP_SUFFIX = "_SOURCE_CONTRACT_ABSENT"


def declared(env, check_id, *, executor=EXECUTOR):
    """The release's declared absence covering `check_id` (`cause`, `next`), or None. Never raises."""
    from guard.adapters.engine_provider import get_provider
    try:
        provider = get_provider(env.engine.name)
        method = getattr(provider, "engine_record_absence", None)
        row = method(env.engine.version, executor) if callable(method) else None
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    if (type(row) is not dict or type(row.get("cause")) is not str or not row["cause"]
            or type(row.get("checks")) is not list or check_id not in row["checks"]):
        return None
    following = row.get("next")
    return {"cause": row["cause"], "next": following if type(following) is str else None}


def contract_absence(env, check_id, lookup):
    """The declaration of `check_id` when `lookup()` also finds no reviewed contract, else None.

    The provider is asked first, so a release without a declaration never runs an extra contract
    lookup; a reviewed contract always wins over a declaration.
    """
    absence = declared(env, check_id)
    if absence is None:
        return None
    return absence if lookup() is None else None


def boot_transport(target, env, *, duration, binary="kubectl", runner=None):
    """The LIF-01 boot transport. A carried startup log prefix is validated exactly as on the reviewed path."""
    from .kubernetes_normal_startup_load import _transport, normal_startup_load_transport
    if type(target) is dict and "startup_log_prefix" in target:
        return normal_startup_load_transport(target, env, duration=duration, binary=binary, runner=runner)
    return _transport(target, env, duration=duration, binary=binary, runner=runner)


def owned_boot_reads(transport, target, gap_prefix):
    """(facts, gaps, failure code or None) of the engine-neutral owned boot reads."""
    from .kubernetes_normal_startup_load import _read_logs, _ready_window
    prefix = target.get("startup_log_prefix") if type(target) is dict else None
    facts = {"owned_boot_window": None, "fixed_boot_prefix": prefix, "boot_prefix_reread": False}
    gaps = [] if prefix is not None else [gap_prefix + "_STARTUP_PREFIX_UNAVAILABLE"]
    failure = gap_prefix + "_OWNER_BEFORE_UNVERIFIED"
    try:
        window, _ = _ready_window(transport)
        if prefix is not None:
            if any(prefix[key] != value for key, value in window.items()):
                raise ValueError
            failure = gap_prefix + "_PREFIX_READ_UNVERIFIED"
            raw = _read_logs(transport, window, prefix["byte_count"])
            if len(raw) != prefix["byte_count"] or sha256_hex(raw) != prefix["sha256"]:
                raise ValueError
        failure = gap_prefix + "_OWNER_AFTER_UNVERIFIED"
        after, _ = _ready_window(transport)
        report = transport.report()
        if after != window or report.get("cleanup_errors") or report["collection_gap"]:
            raise ValueError
    except (AttributeError, KeyError, OSError, TypeError, ValueError, KubernetesBindingError):
        return facts, gaps, failure
    facts.update(owned_boot_window=window, boot_prefix_reread=prefix is not None)
    return facts, gaps, None


def capped_origin(transport):
    """Kubernetes metadata only: never above DECLARED, an EXAMPLE transport stays EXAMPLE."""
    return min(DataOrigin(transport.process_observation_origin), DataOrigin.DECLARED, key=ORIGIN_STRENGTH.__getitem__)


def finish_boot(executor, check, env, *, transport, target, target_sha256, absence, gap_prefix, base_missing,
                option, profile, artifact_name, started, workdir):
    """Run the owned boot reads of a declared absence and return its evidence draft.

    COMPLETED with the gap `<gap_prefix>_SOURCE_CONTRACT_ABSENT` in `supply_boot_missing`, or
    ABORTED with the code of the read that failed. Every challenge step stays not attempted.
    """
    facts, gaps, failure = owned_boot_reads(transport, target, gap_prefix)
    gap = gap_prefix + GAP_SUFFIX
    missing = [*base_missing, *gaps, gap]
    report = transport.report()
    cleanup = sorted(report.get("cleanup_errors", []))
    summary = {"profile": profile, "absence_profile": PROFILE, "target_sha256": target_sha256,
               "environment_sha256": env.ref().sha256, "binding_sha256": report["binding_sha256"], **facts,
               "launch_verified": False, "installed_source_sha256": None, "observation": None,
               "declared_absence": absence, "missing": missing, "gap": gap, "failure": failure}
    error = failure
    artifacts = []
    try:
        path = Path(workdir) / artifact_name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(canonical_json(summary))
        artifacts.append(DraftArtifact(name=path.name, path=path, collector=f"{executor.name}/{executor.version}"))
    except OSError:
        cleanup.append(gap_prefix + "_ARTIFACT_UNAVAILABLE")
        error = error or cleanup[-1]
    return EvidenceDraft(
        status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=capped_origin(transport),
        normal_control={"attempted": False, "succeeded": None,
                        "detail": f"Declared installed-source contract absence ({absence['cause']}): "
                                  "owned engine Pod reads only."},
        challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
        observations={"supply_boot_sessions": {"value": None, "collected": False},
                      "supply_boot_violations": {"value": None, "collected": False},
                      "supply_boot_missing": {"value": missing, "collected": True},
                      "supply_boot_complete": {"value": False, "collected": True},
                      "supply_boot_record_authenticated": {"value": False, "collected": True}},
        comparability={"fixture_sha256": sha256_hex(canonical_json({"profile": profile,
                                                                    "source_scope": "declared_source_absence"})),
                       "config_sha256": None, "model_inventory_sha256": env.model.inventory_sha256,
                       "gpu": env.runtime.gpu_model, "driver": env.runtime.driver, "cpu": env.runtime.cpu},
        config={option: True, "target_sha256": target_sha256}, artifacts=artifacts,
        started_at=started, finished_at=utcnow(), abort_reason=error, cleanup_errors=cleanup)
