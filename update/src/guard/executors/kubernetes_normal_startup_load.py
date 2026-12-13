"""LIF-01's ordinary model load report from a re-read owned boot log prefix."""

from datetime import datetime
from decimal import Decimal
from pathlib import Path, PurePosixPath
import re

from guard.adapters.engine_profiles import supports
from guard.adapters.engine_provider import get_provider
from guard.adapters.vllm_file_read_sensor import dependency
from guard.core.select import check_policy_value
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.comparison import execution_conditions
from guard.runtime.kubernetes_http import (
    ENGINE_CALLBACK_PROFILE, LOG_INTEGRITY_PROFILE, KubernetesBindingError, KubernetesHTTP,
)
from .base import DraftArtifact, EvidenceDraft

NORMAL_OPTION = "normal_startup_load_only"
PROFILE = "kubernetes-owned-normal-startup-load/1"
_CHECK_PROFILE = "supply-boot-stage-budget-v1"
_LIMIT = 65536
_SHA = re.compile(r"[0-9a-f]{64}")
_LOG_TIME = re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
_SOURCE_FILES = frozenset({"v1/worker/gpu_model_runner.py", "utils/mem_utils.py", "platforms/cuda.py",
                           "logger.py", "logging_utils/formatter.py"})
_SOURCE_KEYS = {"source_root", "file_sha256", "logger_call_linenumber", "entrypoint", "required_env", "optional_env", "forbidden_args"}
_COST_LINE = re.compile(rb"(?:\([A-Za-z0-9_-]{1,40} pid=[1-9][0-9]{0,8}\) )?INFO "
                        rb"[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} "
                        rb"\[gpu_model_runner\.py:([0-9]{1,5})\] Model loading took "
                        rb"(-?[0-9]{1,4}\.[0-9]{1,2}) GiB memory and ([0-9]{1,6}\.[0-9]{6}) seconds")
_MISSING = ["resolve_fetch_verify_stage_costs", "compile_stage_cost", "cpu_memory_disk_and_peak_resources",
            "total_budget_and_enforcement", "stop_and_cleanup", "independent_worker_measurements"]


def _stamp(value):
    if type(value) is not str or not _LOG_TIME.fullmatch(value.encode("ascii")):
        raise ValueError("LIF01_BOOT_TIMESTAMP_INVALID")
    return datetime.fromisoformat(value)


def _window_stamp(value):
    """Use the original UTC precision for ordering, including the sub-microsecond remainder."""
    parsed = _stamp(value)
    fraction = value[:-1].partition(".")[2]
    remainder_ns = int(fraction[6:].ljust(3, "0"))
    return parsed, remainder_ns


def _transport(target, env, *, duration, binary, runner):
    if (type(target) is not dict or target.get("lab") is not False or target.get("synthetic") is True
            or not supports(env.engine.name, env.engine.version, "log_integrity")
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError("LIF01_BOOT_TARGET_UNVERIFIED")
    return KubernetesHTTP(target, env, duration=duration, binary=binary, runner=runner, profile=LOG_INTEGRITY_PROFILE)


def normal_startup_load_transport(target, env, *, duration, binary="kubectl", runner=None):
    """Validate a sealed selection and the bounded prefix selector without I/O."""
    transport = _transport(target, env, duration=duration, binary=binary, runner=runner)
    prefix = target.get("startup_log_prefix")
    if (type(prefix) is not dict or set(prefix) != {"byte_count", "sha256", "container_started_at", "ready_at"}
            or type(prefix["byte_count"]) is not int or not 0 < prefix["byte_count"] < _LIMIT
            or type(prefix["sha256"]) is not str or not _SHA.fullmatch(prefix["sha256"])
            or prefix["container_started_at"] != transport.binding["engine"]["started_at"]
            or _window_stamp(prefix["ready_at"]) < _window_stamp(prefix["container_started_at"])):
        raise ValueError("LIF01_BOOT_PREFIX_UNVERIFIED")
    return transport


def _ready_window(transport):
    pod = transport._verify(capture_snapshot=True)["engine"]
    engine = transport.binding["engine"]
    selected, = [row for row in pod["spec"]["containers"] if row["name"] == engine["container"]]
    condition, = [row for row in pod["status"]["conditions"] if row.get("type") == "Ready"]
    started_at, ready_at = engine["started_at"], condition["lastTransitionTime"]
    if engine["restart_count"] != 0 or not _window_stamp(started_at) <= _window_stamp(ready_at) <= (utcnow(), 0):
        raise ValueError("LIF01_BOOT_WINDOW_UNVERIFIED")
    return {"container_started_at": started_at, "ready_at": ready_at}, selected


def _read_logs(transport, window, cap):
    result = transport.engine_logs(window["container_started_at"], cap)
    raw, capture = result.get("stdout_bytes"), result.get("capture") or {}
    if (result.get("returncode") != 0 or type(raw) is not bytes or not 0 < len(raw) <= cap
            or not raw.endswith(b"\n") or capture.get("complete") is not True
            or capture.get("bounded_at_source") is not True or capture.get("truncated") is not False
            or capture.get("timed_out") is not False):
        raise ValueError("LIF01_BOOT_LOG_INCOMPLETE")
    return raw


def capture_startup_log_prefix(target, env, *, duration=15, binary="kubectl", runner=None):
    """Scope a later product read before the driver allows ordinary requests.

    This selector supplies no observations or evidence origin. Both the current
    same-owner source and fixed producer files must still verify in the EVD run.
    """
    try:
        transport = _transport(target, env, duration=duration, binary=binary, runner=runner)
        window, _ = _ready_window(transport)
        raw = _read_logs(transport, window, _LIMIT)
        after, _ = _ready_window(transport)
        if window != after or len(raw) == _LIMIT:
            raise ValueError
        return {"byte_count": len(raw), "sha256": sha256_hex(raw), **window}
    except (AttributeError, KubernetesBindingError, KeyError, TypeError, ValueError):
        raise ValueError("LIF01_BOOT_PREFIX_UNVERIFIED") from None


def _source_lookup(adapter, env):
    """The reviewed startup source contract of the adapter, else of the engine provider (unvalidated)."""
    method = getattr(adapter, "startup_load_source", None)
    return (method(env) if callable(method) else
            get_provider(env.engine.name).evidence_contract("startup_load_source", env))


def _source_profile(adapter, env):
    if adapter is None:
        raise ValueError("LIF01_BOOT_SOURCE_UNQUALIFIED")
    return _validate_source_profile(_source_lookup(adapter, env))


def startup_source_absence(adapter, env, check_id):
    """The release's declared absence for `check_id` when no startup source contract exists, else None."""
    from .supply_source_absence import contract_absence
    return contract_absence(env, check_id, lambda: _source_lookup(adapter, env))


def _validate_source_profile(source):
    if (type(source) is not dict or set(source) != _SOURCE_KEYS
            or type(source["source_root"]) is not str or not source["source_root"].startswith("/")
            or ".." in PurePosixPath(source["source_root"]).parts
            or type(source["file_sha256"]) is not dict or source["file_sha256"].keys() != _SOURCE_FILES
            or any(type(value) is not str or not _SHA.fullmatch(value) for value in source["file_sha256"].values())
            or type(source["logger_call_linenumber"]) is not int or not 1 <= source["logger_call_linenumber"] <= 99999
            or type(source["entrypoint"]) is not list or not source["entrypoint"]
            or any(type(field) is not str or not field.startswith("/") for field in source["entrypoint"])
            or any(type(source[key]) is not dict for key in ("required_env", "optional_env"))
            or type(source["forbidden_args"]) is not list
            or any(type(arg) is not str or not arg.startswith("--") for arg in source["forbidden_args"])):
        raise ValueError("LIF01_BOOT_SOURCE_UNQUALIFIED")
    return source


SENSOR_OVERLAY_SCHEMA = "guard-sensor-overlay/1"
_LIFECYCLE_SETTINGS = "/guard-lifecycle/settings.json"
_PROFILER_MIDDLEWARE = "guard_lifecycle_sensor.Middleware"
# The lifecycle ASGI middleware alone (2026-12-04 user decision): it opens the request
# selection context (SELECTION rows, `asgi_request_sha256`); no profiler arguments (D4).
_LIFECYCLE_MIDDLEWARE_ARGS = ("--middleware", _PROFILER_MIDDLEWARE)


def sensor_overlay(target):
    """What guard itself added to the launch for its sensors (2026-11-30 user decision, LIF-01 option 1).

    The declaration sits in the hashed target, so the evidence records it. Only closed
    values are accepted: the sensor-chain PYTHONPATH, the lifecycle settings path and,
    appended after the original argv, either nothing, the lifecycle ASGI middleware alone
    (2026-12-04) or that middleware with the LIF-14 profiler config. Anything else that
    differs from the original launch still disqualifies the normal startup.
    """
    from guard.collectors import sensor_chain
    overlay = target.get("guard_sensor_overlay")
    if overlay is None:
        return {}, []
    try:
        if type(overlay) is not dict or set(overlay) != {"schema", "env", "args"} or overlay["schema"] != SENSOR_OVERLAY_SCHEMA:
            raise ValueError
        env, args = overlay["env"], overlay["args"]
        # The chain alone, or the chain plus the importable callback package root.
        paths = {sensor_chain.pythonpath({"lifecycle": None}), sensor_chain.pythonpath({"engine_callbacks": None})}
        if (type(env) is not dict or not env or set(env) - {"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"}
                or env.get("PYTHONPATH") not in paths
                or "GUARD_LIFECYCLE_CONFIG" in env and env["GUARD_LIFECYCLE_CONFIG"] != _LIFECYCLE_SETTINGS):
            raise ValueError
        if type(args) is not list:
            raise ValueError
        if args == list(_LIFECYCLE_MIDDLEWARE_ARGS):
            pass  # The lifecycle middleware alone (2026-12-04).
        elif args:
            if len(args) != 4 or args[:3] != [*_LIFECYCLE_MIDDLEWARE_ARGS, "--profiler-config"]:
                raise ValueError
            config = strict_json(args[3].encode(), limit=4096) if type(args[3]) is str else None
            if (type(config) is not dict or set(config) != {"profiler", "torch_profiler_dir", "torch_profiler_with_stack", "ignore_frontend"}
                    or config["profiler"] != "torch" or config["torch_profiler_with_stack"] is not False
                    or config["ignore_frontend"] is not True or type(config["torch_profiler_dir"]) is not str
                    or re.fullmatch(r"/guard-profiler-traces/[0-9a-f]{32}", config["torch_profiler_dir"]) is None):
                raise ValueError
        elif args != []:
            raise ValueError
        return dict(env), list(args)
    except (KeyError, TypeError, ValueError):
        raise ValueError("LIF01_BOOT_LAUNCH_UNQUALIFIED") from None


def _verify_launch(target, container, source):
    selected_env = {}
    overlay_env, overlay_args = sensor_overlay(target)
    added_env = set()
    settings = source["required_env"] | source["optional_env"]
    for row in container.get("env", []):
        name = row["name"]
        if name in overlay_env:
            if row.get("value") != overlay_env[name] or "valueFrom" in row or name in added_env:
                raise ValueError("LIF01_BOOT_LAUNCH_UNQUALIFIED")
            added_env.add(name)
            continue
        if name in {"PYTHONHOME", "PYTHONPATH", "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH"}:
            raise ValueError("LIF01_BOOT_LAUNCH_UNQUALIFIED")
        if name in settings:
            # The API server stores an empty literal value without `value` (e.g. VLLM_LOGGING_PREFIX="").
            value = row.get("value", "") if "valueFrom" not in row else None
            if name in selected_env or value != settings[name]:
                raise ValueError("LIF01_BOOT_LAUNCH_UNQUALIFIED")
            selected_env[name] = value
    protected = [PurePosixPath(path) for path in [source["source_root"], *source["entrypoint"]]]
    args = container.get("args")
    mounts = [PurePosixPath(row["mountPath"]) for row in container.get("volumeMounts", [])]
    if (container.get("command") != source["entrypoint"]
            or type(args) is not list or args != [*target["comparison_config"]["launch"]["argv"], *overlay_args]
            or added_env != overlay_env.keys()
            or any(arg.partition("=")[0].replace("_", "-") in source["forbidden_args"]
                   for arg in args[:len(args) - len(overlay_args)] if arg.startswith("--"))
            or container.get("envFrom") or container.get("tty", False) is not False
            or not source["required_env"].keys() <= selected_env.keys()
            or any(mount.is_relative_to(path) or path.is_relative_to(mount) for mount in mounts for path in protected)):
        raise ValueError("LIF01_BOOT_LAUNCH_UNQUALIFIED")


def _verify_source(transport, source):
    files = [{"root": 0, "relative": filename} for filename in sorted(_SOURCE_FILES)]
    rows = transport.engine_supply_hashes([source["source_root"]], files)
    observed = {row["relative"]: row["sha256"] for row in rows if row["state"] == "hashed"
                and type(row["root"]) is int and row["root"] == 0}
    if len(observed) != len(rows) or observed != source["file_sha256"]:
        raise ValueError("LIF01_BOOT_INSTALLED_SOURCE_MISMATCH")


def _load_cost(raw, window, line_number):
    started, ready = (_window_stamp(window[key]) for key in ("container_started_at", "ready_at"))
    matches = []
    for row in raw.split(b"\n")[:-1]:
        if b"Model loading took " not in row:
            continue
        timestamp, separator, message = row.partition(b" ")
        if not separator or not _LOG_TIME.fullmatch(timestamp):
            raise ValueError("LIF01_BOOT_LOG_TIMESTAMP_UNAVAILABLE")
        event = _window_stamp(timestamp.decode("ascii"))
        if not started <= event <= ready:
            continue
        match = _COST_LINE.fullmatch(message)
        if match and int(match[1]) == line_number:
            matches.append((event, match))
    (event, match), = matches
    return {"stage": "load", "observed_at": event[0].isoformat(),
            "elapsed_us": int(Decimal(match[3].decode("ascii")) * 1000000),
            "reported_allocator_delta_centi_gib": int(Decimal(match[2].decode("ascii")) * 100),
            "allocator_delta_scope": "reported_cuda_torch_allocated_after_minus_before"}


class KubernetesNormalStartupLoadExecutor:
    name = "supply_boot"
    version = "0.1.1+k8s-normal-startup-load"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg = cfg
        self.runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def keys(self):
        return {}

    def validate_policy(self, check, values):
        if (type(self.cfg) is not dict or self.cfg.get(NORMAL_OPTION) is not True or check.id != "LIF-01"
                or check.executor != self.name or check.collection_profile != _CHECK_PROFILE
                or set(self.cfg) - {NORMAL_OPTION, "target", "kubectl_binary", "max_duration_seconds"}
                or type(self.cfg.get("target")) is not str or not self.cfg["target"]):
            raise ValueError("LIF01_BOOT_SCOPE_INVALID")
        if type(values) is not dict or set(values) != {param.key for param in check.policy_params}:
            raise ValueError("LIF01_BOOT_POLICY_INVALID")
        for param in check.policy_params:
            check_policy_value(check.id, param.key, param.type, values[param.key])
        milliseconds, bytes_by_stage = values["supply_stage_budget_ms"], values["supply_stage_budget_bytes"]
        if ("load" not in milliseconds or milliseconds.keys() != bytes_by_stage.keys()
                or any(value < 0 for budget in (milliseconds, bytes_by_stage) for value in budget.values())
                or values["supply_total_budget_ms"] < 1):
            raise ValueError("LIF01_BOOT_POLICY_INVALID")

    def _target_setup(self, raw, env, *, expected_target_sha256, duration, adapter=None):
        target = strict_json(raw, limit=_LIMIT)
        target_sha = sha256_hex(canonical_json(target))
        if target_sha != expected_target_sha256 or self._expected_target_sha256 not in (None, target_sha):
            raise ValueError
        source = (_source_profile(adapter, env) if adapter is not None else
                  _validate_source_profile(get_provider(env.engine.name).evidence_contract("startup_load_source", env)))
        binary = self.cfg.get("kubectl_binary", "kubectl")
        transport = normal_startup_load_transport(target, env, duration=duration, binary=binary, runner=self.runner)
        source_reader = KubernetesHTTP(target, env, duration=duration, binary=binary, runner=self.runner,
            profile=ENGINE_CALLBACK_PROFILE, clock=transport.clock)
        source_reader.deadline = transport.deadline
        return target, target_sha, source, transport, source_reader

    def _declared_setup(self, raw, env, *, expected_target_sha256, duration):
        """The exact target and its boot transport when the release declares no startup source contract."""
        from .supply_source_absence import boot_transport
        target = strict_json(raw, limit=_LIMIT)
        target_sha = sha256_hex(canonical_json(target))
        if target_sha != expected_target_sha256 or self._expected_target_sha256 not in (None, target_sha):
            raise ValueError
        transport = boot_transport(target, env, duration=duration, binary=self.cfg.get("kubectl_binary", "kubectl"),
                                   runner=self.runner)
        return target, target_sha, transport

    def prepared_normal_startup_load(self, check, env, values, *, expected_target_sha256):
        """Validate the saved target, source profile and transport settings without collecting."""
        self.validate_policy(check, values)
        try:
            raw = dependency(self.cfg["target"], None)
            duration = self.cfg.get("max_duration_seconds", 20)
            if startup_source_absence(None, env, check.id) is not None:
                self._declared_setup(raw, env, expected_target_sha256=expected_target_sha256, duration=duration)
                return
            self._target_setup(raw, env, expected_target_sha256=expected_target_sha256, duration=duration)
        except (AttributeError, KubernetesBindingError, KeyError, OSError, OverflowError, TypeError, ValueError):
            raise ValueError("LIF01_BOOT_TARGET_OR_SOURCE_UNVERIFIED") from None

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        started = utcnow()
        duration = self.cfg.get("max_duration_seconds", 20)
        absence = None
        try:
            raw = dependency(self.cfg["target"], None)
            if adapter is None:
                raise ValueError
            absence = startup_source_absence(adapter, env, check.id)
            if absence is not None:
                target, target_sha, transport = self._declared_setup(
                    raw, env, expected_target_sha256=self._expected_target_sha256, duration=duration)
            else:
                target, target_sha, source, transport, source_reader = self._target_setup(
                    raw, env, expected_target_sha256=self._expected_target_sha256, duration=duration, adapter=adapter)
        except (AttributeError, KubernetesBindingError, KeyError, OSError, TypeError, ValueError):
            raise ValueError("LIF01_BOOT_TARGET_OR_SOURCE_UNVERIFIED") from None
        if absence is not None:
            # No reviewed startup source for this release (declared): the owned boot reads only.
            from .supply_source_absence import finish_boot
            return finish_boot(self, check, env, transport=transport, target=target, target_sha256=target_sha,
                               absence=absence, gap_prefix="LIF01_BOOT",
                               base_missing=[*_MISSING, "ordinary_model_load_report"], option=NORMAL_OPTION,
                               profile=PROFILE, artifact_name="startup_load_cost.json", started=started,
                               workdir=workdir)

        prefix = target["startup_log_prefix"]
        observed = None
        failure = "LIF01_BOOT_OWNER_BEFORE_UNVERIFIED"
        try:
            window, container = _ready_window(transport)
            if any(prefix[key] != value for key, value in window.items()):
                raise ValueError
            _verify_launch(target, container, source)
            failure = "LIF01_BOOT_INSTALLED_SOURCE_UNVERIFIED"
            _verify_source(source_reader, source)
            failure = "LIF01_BOOT_PREFIX_READ_UNVERIFIED"
            raw = _read_logs(transport, window, prefix["byte_count"])
            if len(raw) != prefix["byte_count"] or sha256_hex(raw) != prefix["sha256"]:
                raise ValueError
            failure = "LIF01_BOOT_LOAD_REPORT_UNAVAILABLE"
            cost = _load_cost(raw, window, source["logger_call_linenumber"])
            failure = "LIF01_BOOT_OWNER_AFTER_UNVERIFIED"
            after, container = _ready_window(transport)
            _verify_launch(target, container, source)
            _verify_source(source_reader, source)
            if after == window and not any(t.report()["cleanup_errors"] or t.report()["collection_gap"]
                                           for t in (transport, source_reader)):
                observed = {"role": "normal", "profile": PROFILE, "engine_reported_load_cost": cost}
        except (AttributeError, KubernetesBindingError, KeyError, OSError, TypeError, ValueError):
            pass

        cleanup = sorted(set(transport.report()["cleanup_errors"] + source_reader.report()["cleanup_errors"]))
        missing = _MISSING + ([] if observed else ["ordinary_model_load_report"])
        time_budget, violations = None, []
        if observed:
            # The reviewed log is emitted after the load continues to completion.
            # Its six-decimal seconds can prove a strict overrun of an integer-ms
            # limit. The reported allocation delta cannot prove a peak-byte overrun.
            elapsed_us = cost["elapsed_us"]
            limit_us = values["supply_stage_budget_ms"]["load"] * 1000
            exceeded = elapsed_us > limit_us
            time_budget = {"elapsed_us": elapsed_us, "limit_us": limit_us, "exceeded": exceeded}
            if exceeded:
                violations.append({"reason": "stage_budget_exceeded_without_stop", "stage": "load"})
        settings = {NORMAL_OPTION: True, "max_duration_seconds": duration, "boot_log_cap": _LIMIT,
                    "source_file_roles": sorted(_SOURCE_FILES)}
        conditions_sha = (sha256_hex(canonical_json(execution_conditions(target, settings, [])))
                          if observed and target.get("comparison_config") else None)
        summary = {"profile": PROFILE, "target_sha256": target_sha, "environment_sha256": env.ref().sha256,
                   "binding_sha256": transport.report()["binding_sha256"], "fixed_boot_prefix": prefix,
                   "installed_source_sha256": source["file_sha256"] if observed else None,
                   "source_log_call_linenumber": source["logger_call_linenumber"] if observed else None,
                   "observation": observed, "conditions_sha256": conditions_sha, "missing": missing,
                   "reported_load_time_budget": time_budget,
                   "gap": None if observed else failure}
        error = None if observed else failure
        artifacts = []
        try:
            path = Path(workdir) / "startup_load_cost.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=f"{self.name}/{self.version}"))
        except OSError:
            cleanup.append("LIF01_BOOT_ARTIFACT_UNAVAILABLE")
            error = error or cleanup[-1]
        origin = DataOrigin(transport.process_observation_origin)
        if error and origin == DataOrigin.MEASURED:
            origin = DataOrigin.DECLARED
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={"attempted": False, "succeeded": None,
                            "detail": "Ordinary load report only; complete startup resource budget not established."},
            challenges=[{"step": step, "attempted": index == 0 and observed is not None}
                        for index, step in enumerate(check.challenge_steps)],
            observations={"supply_boot_sessions": {"value": [observed] if observed else None, "collected": observed is not None},
                          "supply_boot_violations": {"value": violations or None, "collected": bool(violations)},
                          "supply_boot_missing": {"value": missing, "collected": True},
                          "supply_boot_complete": {"value": False, "collected": True},
                          "supply_boot_record_authenticated": {"value": False, "collected": True}},
            comparability={"fixture_sha256": sha256_hex(canonical_json({"profile": PROFILE, "source_scope": "ordinary_load"})),
                           "config_sha256": conditions_sha, "model_inventory_sha256": env.model.inventory_sha256,
                           "gpu": env.runtime.gpu_model, "driver": env.runtime.driver, "cpu": env.runtime.cpu},
            config={NORMAL_OPTION: True, "target_sha256": target_sha}, artifacts=artifacts,
            started_at=started, finished_at=utcnow(), abort_reason=error, cleanup_errors=cleanup)
