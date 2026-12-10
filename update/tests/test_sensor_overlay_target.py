"""Stock target + exact declared sensor overlay: guard sensor record reads only (2026-12-03 D1~D6)."""
from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from guard.collectors import sensor_chain
from guard.executors import execution_scope
from guard.executors import sensor_overlay_target as subject
from guard.executors.kubernetes_lab_targets import LAB_TARGET_REQUIRED, PRODUCER_UNREGISTERED, lab_target_gap
from guard.executors.kubernetes_lifecycle_capture import KubernetesCaptureError, KubernetesLifecycleReader
from guard.executors.kubernetes_normal_startup_load import SENSOR_OVERLAY_SCHEMA
from guard.models import DataOrigin, ORIGIN_STRENGTH
from guard.runtime.kubernetes_binding import validate_capture_target
from tests.lifecycle_fixtures import case  # noqa: F401 (fixture)
from tests.test_kubernetes_lifecycle import group, target, PRIVATE  # noqa: F401 (fixtures)

UID = "12345678-1234-1234-1234-1234567890ab"
COMMAND = ["/usr/local/bin/vllm-entry"]
ARGV = ["serve", "/models", "--max-model-len", "4096"]
STOCK_ENV = [{"name": "HF_HUB_OFFLINE", "value": "1"}, {"name": "VLLM_USE_V2_MODEL_RUNNER", "value": "0"},
             {"name": "HOME", "value": "/cache/home-" + PRIVATE}]
STOCK_MOUNTS = [{"name": "model", "mountPath": "/models", "readOnly": True}, {"name": "cache", "mountPath": "/cache"}]
STOCK_VOLUMES = [{"name": "model", "hostPath": {"path": "/srv/models/r", "type": "Directory"}},
                 {"name": "cache", "hostPath": {"path": "/srv/cache/run", "type": "Directory"}}]
# Lifecycle + callback parts, no profiler arguments (D4).
OVERLAY_NAMES = ("sensor-chain", "lifecycle-assets", "lifecycle-data", "engine-callbacks", "profiler-traces")
OVERLAY_ENV = {"PYTHONPATH": sensor_chain.pythonpath({"lifecycle": None, "engine_callbacks": None}),
               "GUARD_LIFECYCLE_CONFIG": "/guard-lifecycle/settings.json"}


def stock_pod():
    container = {"name": "engine", "command": list(COMMAND), "args": list(ARGV), "env": deepcopy(STOCK_ENV),
                 "volumeMounts": deepcopy(STOCK_MOUNTS)}
    return {"metadata": {"uid": UID}, "spec": {"containers": [container], "volumes": deepcopy(STOCK_VOLUMES)}}


def overlay_rows(names=OVERLAY_NAMES):
    mounts, volumes = [], []
    for name in sensor_chain.OVERLAY_MOUNTS:
        if name in names:
            path, read_only = sensor_chain.OVERLAY_MOUNTS[name]
            mounts.append({"name": name, "mountPath": path, "readOnly": read_only})
            volumes.append({"name": name, "hostPath": {"path": "/run/" + name, "type": "Directory"}})
    return mounts, volumes


def overlay_pod():
    pod = stock_pod()
    container = pod["spec"]["containers"][0]
    container["env"] += [{"name": name, "value": value} for name, value in OVERLAY_ENV.items()]
    mounts, volumes = overlay_rows()
    # As the API server returns it: `readOnly: false` is omitted.
    container["volumeMounts"] += [{k: v for k, v in row.items() if not (k == "readOnly" and v is False)} for row in mounts]
    pod["spec"]["volumes"] += volumes
    return pod


def stock_target(**changes):
    mounts, volumes = overlay_rows()
    value = {"lab": False, "engine": {"command": list(COMMAND)}, "comparison_config": {"launch": {"argv": list(ARGV)}},
             "guard_sensor_overlay": {"schema": SENSOR_OVERLAY_SCHEMA, "env": dict(OVERLAY_ENV), "args": []},
             "guard_sensor_mounts": {"schema": execution_scope.SENSOR_MOUNTS_SCHEMA, "mounts": mounts, "volumes": volumes},
             "guard_stock_container": subject.stock_container_record(stock_pod(), "engine")}
    value.update(changes)
    return value


def codes(target, pod):
    with pytest.raises(subject.SensorOverlayTargetError) as error:
        subject.qualify(target, pod, "engine")
    assert str(error.value) == subject.UNQUALIFIED
    return set(error.value.codes)


def test_exact_overlay_on_the_recorded_stock_container_qualifies():
    target = stock_target()
    value = subject.qualify(target, overlay_pod(), "engine")
    assert value["schema"] == "guard-sensor-overlay-target/1" and value["pod_uid"] == UID
    assert value["excluded_mounts"] == sorted(OVERLAY_NAMES)
    assert subject.valid_qualification(value, UID) and not subject.valid_qualification(value, "other")
    # The original record keeps environment values only as SHA-256.
    record = json.dumps(target["guard_stock_container"])
    assert PRIVATE not in record and [row["name"] for row in target["guard_stock_container"]["env"]] == [
        "HF_HUB_OFFLINE", "VLLM_USE_V2_MODEL_RUNNER", "HOME"]


MIDDLEWARE = ["--middleware", "guard_lifecycle_sensor.Middleware"]


def test_the_lifecycle_middleware_alone_qualifies_when_declared_and_running():
    # 2026-12-04 user decision: the campaign overlay carries the lifecycle ASGI middleware, no profiler config.
    target, pod = stock_target(), overlay_pod()
    target["guard_sensor_overlay"]["args"] = list(MIDDLEWARE)
    pod["spec"]["containers"][0]["args"] = ARGV + MIDDLEWARE
    value = subject.qualify(target, pod, "engine")
    assert value["pod_uid"] == UID and value["excluded_mounts"] == sorted(OVERLAY_NAMES)
    assert subject.statically_declared(target) is True


@pytest.mark.parametrize("change", ["declared-not-running", "running-not-declared", "other-class"])
def test_the_lifecycle_middleware_must_match_the_declaration_exactly(change):
    target, pod = stock_target(), overlay_pod()
    container = pod["spec"]["containers"][0]
    if change == "declared-not-running":
        target["guard_sensor_overlay"]["args"] = list(MIDDLEWARE)
    elif change == "running-not-declared":
        container["args"] = ARGV + MIDDLEWARE
    else:
        target["guard_sensor_overlay"]["args"] = list(MIDDLEWARE)
        container["args"] = ARGV + [MIDDLEWARE[0], "other.Middleware"]
    assert "SUP04_ARGS_CHANGED" in codes(target, pod)


def _mutate(change):
    target, pod = stock_target(), overlay_pod()
    container, spec = pod["spec"]["containers"][0], pod["spec"]
    if change == "extra-mount":
        container["volumeMounts"].append({"name": "extra", "mountPath": "/extra"})
        spec["volumes"].append({"name": "extra", "emptyDir": {}})
    elif change == "stock-mount-path":
        container["volumeMounts"][1]["mountPath"] = "/cache2"
    elif change == "stock-read-only":
        container["volumeMounts"][0]["readOnly"] = False
    elif change == "overlay-read-only":
        row, = [r for r in container["volumeMounts"] if r["name"] == "lifecycle-data"]
        row["readOnly"] = True
    elif change == "stock-host-type":
        spec["volumes"][0]["hostPath"]["type"] = "DirectoryOrCreate"
    elif change == "overlay-host-type":
        row, = [v for v in spec["volumes"] if v["name"] == "profiler-traces"]
        row["hostPath"]["type"] = "DirectoryOrCreate"
    elif change == "declared-not-observed":
        mounts, volumes = overlay_rows((*OVERLAY_NAMES, "record-transport"))
        target["guard_sensor_mounts"] = {"schema": execution_scope.SENSOR_MOUNTS_SCHEMA, "mounts": mounts,
                                         "volumes": volumes}
    elif change == "profiler-traces-missing":
        container["volumeMounts"] = [r for r in container["volumeMounts"] if r["name"] != "profiler-traces"]
        spec["volumes"] = [v for v in spec["volumes"] if v["name"] != "profiler-traces"]
    elif change == "command":
        container["command"] = ["/bin/sh", "-c", "x"]
    elif change == "args-added":
        container["args"].append("--enable-lora")
    elif change == "overlay-env-changed":
        container["env"][-1]["value"] = "/tmp/settings.json"
    elif change == "overlay-env-missing":
        container["env"].pop()
    elif change == "env-from":
        container["envFrom"] = [{"configMapRef": {"name": "x"}}]
    elif change == "stock-env-value":
        container["env"][0]["value"] = "0"
    elif change == "stock-env-added":
        container["env"].insert(0, {"name": "VLLM_LOGGING_LEVEL", "value": "DEBUG"})
    elif change == "code-env":
        container["env"].insert(0, {"name": "LD_PRELOAD", "value": "/x.so"})
    elif change == "overlay-mounted-twice":
        # The overlay volume mounted a second time, with a subPath onto the engine code.
        container["volumeMounts"].append({"name": "lifecycle-data", "subPath": "x",
                                          "mountPath": "/usr/local/lib/python3.12/dist-packages/engine/x"})
    elif change == "undeclared-overlay-volume":
        container["volumeMounts"].append({"name": "native-input-data", "mountPath": "/opt/data"})
        spec["volumes"].append({"name": "native-input-data", "hostPath": {"path": "/run/n", "type": "Directory"}})
    elif change == "sidecar":
        spec["containers"].append({"name": "helper"})
    return target, pod


@pytest.mark.parametrize("change,expected", [
    ("extra-mount", {"SENSOR_OVERLAY_STOCK_MOUNTS_CHANGED", "SENSOR_OVERLAY_STOCK_VOLUMES_CHANGED"}),
    ("stock-mount-path", {"SENSOR_OVERLAY_STOCK_MOUNTS_CHANGED"}),
    ("stock-read-only", {"SENSOR_OVERLAY_STOCK_MOUNTS_CHANGED"}),
    ("overlay-read-only", {"SUP04_SENSOR_OVERLAY_INCOMPLETE"}),
    ("stock-host-type", {"SENSOR_OVERLAY_STOCK_VOLUMES_CHANGED"}),
    ("overlay-host-type", {"SUP04_SENSOR_OVERLAY_INCOMPLETE"}),
    ("declared-not-observed", {"SUP04_SENSOR_MOUNTS_DECLARED_NOT_OBSERVED"}),
    ("profiler-traces-missing", {"SUP04_SENSOR_OVERLAY_INCOMPLETE"}),
    ("command", {"SUP04_COMMAND_CHANGED"}),
    ("args-added", {"SUP04_ARGS_CHANGED"}),
    ("overlay-env-changed", {"SUP04_OVERLAY_ENV_CHANGED"}),
    ("overlay-env-missing", {"SUP04_OVERLAY_ENV_MISSING"}),
    ("env-from", {"SUP04_ENV_FROM_UNRESOLVED"}),
    ("stock-env-value", {"SENSOR_OVERLAY_STOCK_ENV_CHANGED"}),
    ("stock-env-added", {"SENSOR_OVERLAY_STOCK_ENV_CHANGED"}),
    ("code-env", {"SUP04_UNDECLARED_CODE_ENV", "SENSOR_OVERLAY_STOCK_ENV_CHANGED"}),
    ("sidecar", {"SENSOR_OVERLAY_POD_CONTAINERS_CHANGED"}),
    ("overlay-mounted-twice", {"SENSOR_OVERLAY_MOUNTS_DUPLICATED"}),
    ("undeclared-overlay-volume", {"SENSOR_OVERLAY_MOUNTS_DUPLICATED"}),
])
def test_anything_beyond_the_declared_overlay_is_refused(change, expected):
    target, pod = _mutate(change)
    assert expected <= codes(target, pod)


@pytest.mark.parametrize("change,expected", [
    ("undeclared", "SENSOR_OVERLAY_UNDECLARED"),
    ("lab", "SENSOR_OVERLAY_TARGET_NOT_STOCK"),
    ("invalid-overlay", "SENSOR_OVERLAY_DECLARATION_INVALID"),
    ("callback-only", "SENSOR_OVERLAY_PART_UNDECLARED"),
    ("mounts-undeclared", "SENSOR_OVERLAY_MOUNTS_UNDECLARED"),
    ("profiler-traces-undeclared", "SENSOR_OVERLAY_MOUNTS_INCOMPLETE"),
    ("unrecorded", "SENSOR_OVERLAY_STOCK_CONTAINER_UNRECORDED"),
])
def test_static_declaration_is_required(change, expected):
    target = stock_target()
    if change == "undeclared":
        del target["guard_sensor_overlay"]
    elif change == "lab":
        target["lab"] = True  # A lab target never mixes with the overlay admission.
    elif change == "invalid-overlay":
        target["guard_sensor_overlay"]["env"]["LD_PRELOAD"] = "/x.so"
    elif change == "callback-only":
        target["guard_sensor_overlay"]["env"] = {"PYTHONPATH": OVERLAY_ENV["PYTHONPATH"]}
    elif change == "mounts-undeclared":
        del target["guard_sensor_mounts"]
    elif change == "profiler-traces-undeclared":
        mounts, volumes = overlay_rows(tuple(n for n in OVERLAY_NAMES if n != "profiler-traces"))
        target["guard_sensor_mounts"] = {"schema": execution_scope.SENSOR_MOUNTS_SCHEMA, "mounts": mounts,
                                         "volumes": volumes}
    else:
        del target["guard_stock_container"]
    assert codes(target, overlay_pod()) == {expected}
    assert subject.statically_declared(target) is False


def _transport(pod):
    calls = []

    def verify():
        calls.append(1)
        return {"engine": pod}
    return SimpleNamespace(_verify=verify, binding={"engine": {"container": "engine", "pod_uid": UID}}), calls


def test_executor_admission_records_the_qualification_and_rechecks_the_same_pod():
    pod = overlay_pod()
    transport, calls = _transport(pod)
    summary = {"diagnostic_codes": []}
    value = subject.for_reader(stock_target(), transport, summary)
    assert value is not None and summary["sensor_overlay_target"]["qualified"] is True
    assert subject.recheck(value, stock_target(), transport, summary) is True and summary["diagnostic_codes"] == []
    pod["spec"]["containers"][0]["env"].append({"name": "EXTRA", "value": "1"})
    assert subject.recheck(value, stock_target(), transport, summary) is False
    assert summary["diagnostic_codes"] == [subject.RECHECK_UNVERIFIED] and len(calls) == 3


def test_lab_targets_keep_their_path_and_unqualified_stock_targets_record_why():
    transport, calls = _transport(overlay_pod())
    summary = {"diagnostic_codes": []}
    assert subject.for_reader({"lab": True}, transport, summary) is None and calls == []
    assert summary == {"diagnostic_codes": []} and subject.recheck(None, {"lab": True}, transport, summary)
    summary = {"diagnostic_codes": []}
    assert subject.for_reader(stock_target(guard_stock_container=None), transport, summary) is None
    assert summary["diagnostic_codes"] == [subject.UNQUALIFIED]
    assert summary["sensor_overlay_target"]["diagnostic_codes"] == ["SENSOR_OVERLAY_STOCK_CONTAINER_UNRECORDED"]
    # A target without the static declaration is refused before any Kubernetes read.
    assert calls == []
    broken = SimpleNamespace(_verify=lambda: (_ for _ in ()).throw(RuntimeError(PRIVATE)),
                             binding=transport.binding)
    summary = {"diagnostic_codes": []}
    assert subject.for_reader(stock_target(), broken, summary) is None
    assert summary["sensor_overlay_target"]["diagnostic_codes"] == ["SENSOR_OVERLAY_TARGET_POD_UNAVAILABLE"]
    assert PRIVATE not in json.dumps(summary)


def _qualification(target):
    return {"schema": subject.SCHEMA, "target_sha256": "a" * 64, "overlay_sha256": "b" * 64,
            "stock_container_sha256": "c" * 64, "pod_uid": target["kubernetes"]["engine"]["pod_uid"],
            "excluded_mounts": list(OVERLAY_NAMES)}


def test_reader_refuses_a_stock_target_without_qualification(group, target):
    target["lab"] = False
    with pytest.raises(ValueError, match="KUBERNETES_CAPTURE_TARGET_INVALID"):
        validate_capture_target(target, group.env)
    with pytest.raises(ValueError):
        KubernetesLifecycleReader(target, group.env, group.prepared,
                                  runner=lambda *a, **k: pytest.fail("unexpected remote call"))


def test_qualified_stock_reader_reads_only_and_never_seals(group, target):
    target["lab"] = False
    qualification = _qualification(target)
    reader = KubernetesLifecycleReader(target, group.env, group.prepared, overlay_qualification=qualification,
                                       runner=lambda *a, **k: pytest.fail("unexpected remote call"))
    # The provenance branch stays the stock one; the report names the admission and keeps the producer unauthenticated.
    assert reader.lab is False
    report = reader.report()
    assert report["target_class"] == subject.TARGET_CLASS and report["producer_authenticated"] is False
    assert len(report["overlay_qualification_sha256"]) == 64
    # Sealing writes the session control file: refused before any remote call (D3).
    argv = ["python3", "-c", reader.programs["seal"], reader.session, str(reader.file_read_limit)]
    with pytest.raises(KubernetesCaptureError):
        reader.exec_bounded(reader.binding["engine"]["container"], argv, timeout=5, max_bytes=4096)
    assert reader.seal_session() == {"sealed": False} and not reader.rows
    # The same argv is the seal program on a lab reader: the refusal above is the stock admission.
    target["lab"] = True
    lab_reader = KubernetesLifecycleReader(target, group.env, group.prepared,
                                           runner=lambda *a, **k: pytest.fail("unexpected remote call"))
    assert lab_reader._program(reader.binding["engine"]["container"], argv, 4096) == "seal"


@pytest.mark.parametrize("damage", ["read-only", "lab", "pod-uid", "shape"])
def test_qualification_never_combines_with_read_only_or_a_lab_target(group, target, damage):
    target["lab"] = False
    qualification = _qualification(target)
    options = {}
    if damage == "read-only":
        options["read_only"] = True
    elif damage == "lab":
        target["lab"] = True
    elif damage == "pod-uid":
        qualification["pod_uid"] = "00000000-0000-0000-0000-000000000000"
    else:
        qualification["extra"] = True
    with pytest.raises(KubernetesCaptureError):
        KubernetesLifecycleReader(target, group.env, group.prepared, overlay_qualification=qualification,
                                  runner=lambda *a, **k: pytest.fail("unexpected remote call"), **options)
    if damage == "lab":
        with pytest.raises(ValueError, match="KUBERNETES_CAPTURE_TARGET_INVALID"):
            validate_capture_target(target, group.env, overlay_qualified=True)


def test_existing_read_only_binding_path_is_unchanged(group, target):
    target["lab"] = False
    assert validate_capture_target(target, group.env, require_lab=False)["run_id"] == target["run_id"]
    target["lab"] = True
    assert validate_capture_target(target, group.env)["run_id"] == target["run_id"]


def _write(tmp_path, value):
    path = tmp_path / "target.json"
    path.write_text(json.dumps(value))
    return {"target": str(path)}


@pytest.mark.parametrize("check", ["LIF-12", "REQ-12"])
def test_reader_checks_pass_the_gate_only_with_a_static_overlay_declaration(tmp_path, check):
    assert lab_target_gap(check, "request_termination", _write(tmp_path, stock_target())) is None
    assert lab_target_gap(check, "request_termination", _write(tmp_path, {"lab": False})) == (
        LAB_TARGET_REQUIRED + "; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED")


@pytest.mark.parametrize("check,executor", [("LIF-07", "initialization"), ("LIF-14", "profiler_observation"),
                                            ("REQ-06", "stored_responses")])
def test_opened_lab_checks_pass_the_gate_with_the_static_overlay_declaration(tmp_path, check, executor):
    # 2026-12-04 user decision: the D6 lab-only stop is replaced by the static declaration here and
    # the stock overlay admission (Pod qualification, owned namespaces) inside the executor.
    assert lab_target_gap(check, executor, _write(tmp_path, stock_target())) is None
    assert lab_target_gap(check, executor, _write(tmp_path, {"lab": False})) == (
        LAB_TARGET_REQUIRED + "; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED")
    assert lab_target_gap(check, executor, _write(tmp_path, {"lab": True})) is None


def test_req06_declaration_needs_no_sensor_part():
    # REQ-06 reads no sensor record: its gate asks the declaration for no part; the lifecycle readers ask for lifecycle.
    # 2026-12-04 user decision (third branch): the re-qualified producers' stock overlay paths declare their own part.
    from guard.executors.kubernetes_lab_targets import REGISTERED_PRODUCER_CHECKS, STOCK_OVERLAY_PARTS
    assert STOCK_OVERLAY_PARTS[("REQ-06", "stored_responses")] == frozenset()
    assert {STOCK_OVERLAY_PARTS[key] for key in STOCK_OVERLAY_PARTS
            if key[0] != "REQ-06" and key not in REGISTERED_PRODUCER_CHECKS} == {subject.READER_PARTS}
    assert STOCK_OVERLAY_PARTS[("REQ-08", "input_validation")] == frozenset({"native_input"})
    assert STOCK_OVERLAY_PARTS[("REQ-09", "input_validation")] == frozenset({"native_input"})
    assert STOCK_OVERLAY_PARTS[("REQ-10", "sampling_validation")] == frozenset({"engine_callbacks"})
    assert STOCK_OVERLAY_PARTS[("REQ-19", "engine_sensor")] == frozenset({"engine_callbacks"})
    assert STOCK_OVERLAY_PARTS[("REQ-20", "engine_sensor")] == frozenset({"engine_callbacks"})
    assert subject.statically_declared(stock_target(), frozenset())


@pytest.mark.parametrize("check,executor,cause", [
    ("OBS-05", "boundary_egress", "LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV"),
    # 2026-12-04 user decisions ("lab 전용 점검을 기본 대상에서 연다", third branch): REQ-08's stock path
    # needs a registered re-qualified producer first; with no registry row it stops before access.
    ("REQ-08", "input_validation", PRODUCER_UNREGISTERED),
])
def test_remaining_lab_checks_stop_before_access_even_with_the_overlay(tmp_path, check, executor, cause):
    assert lab_target_gap(check, executor, _write(tmp_path, stock_target())) == f"{LAB_TARGET_REQUIRED}; {cause}"
    assert lab_target_gap(check, executor, _write(tmp_path, {"lab": True})) is None


def test_obs05_local_observation_entry_is_not_the_lab_path(tmp_path):
    # 2026-12-11 (NOT_RUN 0): OBS-05 under a usage-forbidding policy runs the OBS-04 local observation path on
    # the stock target. Only the exact `local_observation_only: true` entry under a policy with usage_allowed
    # exactly false passes; the executor then checks the same and no sink. Otherwise the lab cause stays.
    cause = f"{LAB_TARGET_REQUIRED}; LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV"
    forbidding = {"usage_allowed": False}
    for target in ({"lab": False}, stock_target()):
        section = _write(tmp_path, target)
        local = {**section, "local_observation_only": True}
        assert lab_target_gap("OBS-05", "boundary_egress", local, forbidding) is None
        # An allowing, unset or unreadable policy keeps the lab cause (NOT_RUN, not an executor failure).
        for policy in ({"usage_allowed": True}, {"usage_allowed": "false"}, {"usage_allowed": 0}, {}, None):
            assert lab_target_gap("OBS-05", "boundary_egress", local, policy) == cause
        assert lab_target_gap("OBS-05", "boundary_egress", local) == cause
        for marker in (False, "true", 1):
            assert lab_target_gap("OBS-05", "boundary_egress", {**section, "local_observation_only": marker},
                                  forbidding) == cause
        assert lab_target_gap("OBS-05", "boundary_egress", section, forbidding) == cause
    # The marker and the forbidding policy open no other gated check.
    section = {**_write(tmp_path, {"lab": False}), "local_observation_only": True}
    assert lab_target_gap("LIF-07", "initialization", section, forbidding) == (
        LAB_TARGET_REQUIRED + "; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED")


def test_not_run_stops_carry_no_example_origin():
    # A stop before access (OBS-05, REQ-08, an undeclared overlay): its NOT_RUN record is at most DECLARED, so official holds.
    from guard.core.run import _not_run_origin
    assert _not_run_origin(SimpleNamespace(data_origin="MEASURED")) == DataOrigin.DECLARED


class _Draft(SimpleNamespace):
    def finish_collection(self, ceiling, gap, cleanup):
        self.data_origin = min(self.data_origin, ceiling, key=lambda v: ORIGIN_STRENGTH[v])
        return self


@pytest.mark.parametrize("module,name", [("kubernetes_request_termination", "KubernetesRequestTerminationExecutor"),
                                         ("kubernetes_request_attempts", "KubernetesRequestAttemptsExecutor"),
                                         ("kubernetes_retry_nonoccurrence", "KubernetesRetryNonoccurrenceExecutor"),
                                         ("kubernetes_model_authorization", "KubernetesModelAuthorizationExecutor")])
def test_overlay_reads_stay_declared_never_measured(monkeypatch, module, name):
    import importlib
    from guard.executors import http_common
    executor_class = getattr(importlib.import_module("guard.executors." + module), name)
    monkeypatch.setattr(http_common.HttpCheckExecutor, "_finish",
                        lambda self, ctx: _Draft(data_origin=DataOrigin.MEASURED, status=None, abort_reason=None,
                                                 cleanup_errors=[]))
    executor = executor_class({})
    ctx = SimpleNamespace(env=SimpleNamespace(data_origin=DataOrigin.MEASURED), target={"lab": False},
                          _termination_gap=False, _termination_cleanup=[], _model_gap=False, _model_cleanup=[])
    assert executor._finish(ctx).data_origin == DataOrigin.DECLARED


WORKER_NAMES = OVERLAY_NAMES + ("worker-security", "worker-security-data", "security-sentinel-denied")


def _worker_overlay():
    mounts, volumes = overlay_rows(WORKER_NAMES)
    target = stock_target(guard_sensor_mounts={"schema": execution_scope.SENSOR_MOUNTS_SCHEMA,
                                               "mounts": mounts, "volumes": volumes})
    pod = stock_pod()
    container = pod["spec"]["containers"][0]
    container["env"] += [{"name": name, "value": value} for name, value in OVERLAY_ENV.items()]
    container["volumeMounts"] += [{k: v for k, v in row.items() if not (k == "readOnly" and v is False)}
                                  for row in mounts]
    pod["spec"]["volumes"] += volumes
    return target, pod


def test_worker_probe_part_is_declared_only_by_all_of_its_mounts():
    parts = frozenset({"worker_security"})
    assert sensor_chain.PART_MOUNTS["worker_security"] <= set(sensor_chain.OVERLAY_MOUNTS)
    assert "worker_security" in sensor_chain.MOUNT_DECLARED_PARTS
    assert sensor_chain.OVERLAY_MOUNTS["worker-security-data"] == ("/guard-worker-security/data", False)
    assert sensor_chain.OVERLAY_MOUNTS["security-sentinel-denied"] == ("/guard-security-denied", True)
    # The worker probe mounts change neither the import path nor the env-visible parts.
    assert "worker_security" not in sensor_chain.IMPORT_ROOTS and "worker_security" not in sensor_chain.ROOTS
    target, pod = _worker_overlay()
    subject.declaration(target, parts)
    value = subject.qualify(target, pod, "engine", parts=parts)
    assert set(value["excluded_mounts"]) == set(WORKER_NAMES)
    transport, _ = _transport(pod)
    summary = {"diagnostic_codes": []}
    assert subject.for_reader(target, transport, summary, parts=parts) == value
    assert subject.recheck(value, target, transport, summary, parts=parts) and summary["diagnostic_codes"] == []
    # The lifecycle-only declaration does not declare the worker probe.
    with pytest.raises(subject.SensorOverlayTargetError) as error:
        subject.declaration(stock_target(), parts)
    assert error.value.codes == ["SENSOR_OVERLAY_PART_UNDECLARED"]
    summary = {"diagnostic_codes": []}
    assert subject.for_reader(stock_target(), _transport(overlay_pod())[0], summary, parts=parts) is None
    assert summary["diagnostic_codes"] == [subject.UNQUALIFIED]
    # One missing mount of the part is not a declaration of it.
    mounts, volumes = overlay_rows(WORKER_NAMES[:-1])
    partial = stock_target(guard_sensor_mounts={"schema": execution_scope.SENSOR_MOUNTS_SCHEMA,
                                                "mounts": mounts, "volumes": volumes})
    with pytest.raises(subject.SensorOverlayTargetError) as error:
        subject.declaration(partial, parts)
    assert error.value.codes == ["SENSOR_OVERLAY_PART_UNDECLARED"]
