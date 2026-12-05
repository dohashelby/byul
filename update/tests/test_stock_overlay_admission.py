"""Lab-only checks opened on the stock target + declared overlay (2026-12-04 user decision).

`sensor_overlay_target.admit` qualifies the engine Pod against its declared overlay and, for a
state-changing caller, requires every bound role namespace to carry `byul.lab/owned=true` with
its bound UID. The LIF-07, LIF-14 and REQ-06 transports accept a `lab: false` target only with
such an admission. kubectl, Pods and replies here are EXAMPLE fakes; nothing is a measurement.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from guard.executors import sensor_overlay_target as subject
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.test_lifecycle_capture import external  # noqa: F401 (fixture)
from tests.test_sensor_overlay_target import UID, overlay_pod, stock_target

OVERLAY_KEYS = ("guard_sensor_overlay", "guard_sensor_mounts", "guard_stock_container")
NAMESPACE_UID = "abcdef01-2345-6789-abcd-ef0123456789"
OTHER_UID = "abcdef01-2345-6789-abcd-ef0123456780"


def _binding(*, routed=False):
    engine = {"namespace": "run-a", "namespace_uid": NAMESPACE_UID, "pod_uid": UID, "container": "engine"}
    binding = {"engine": engine, "probe": {"namespace": "run-a", "namespace_uid": NAMESPACE_UID}}
    if routed:
        binding["gateway"] = {"namespace": "run-a", "namespace_uid": NAMESPACE_UID}
        binding["external_probe"] = {"namespace": "run-b", "namespace_uid": OTHER_UID}
    return binding


def _namespace(name, uid, **changes):
    metadata = {"name": name, "uid": uid, "labels": {subject.OWNED_LABEL: "true"}}
    metadata.update(changes)
    return {"kind": "Namespace", "metadata": metadata}


class _Transport:
    """The bound Pod read (`_verify`) and the bound namespace read (`_call`) of a transport."""

    def __init__(self, *, pod=None, namespaces=None, routed=False):
        self.binding = _binding(routed=routed)
        self.pod = pod or overlay_pod()
        self.namespaces = namespaces if namespaces is not None else [_namespace("run-a", NAMESPACE_UID)]
        self.calls = []

    def _verify(self):
        self.calls.append("verify")
        return {"engine": deepcopy(self.pod)}

    def _call(self, args, **kwargs):
        self.calls.append(tuple(args))
        return {"kind": "List", "items": deepcopy(self.namespaces)}


def _admit(transport, *, target=None, state_change=True, parts=subject.READER_PARTS, binding=None):
    summary = {"diagnostic_codes": []}
    value = subject.admit(stock_target() if target is None else target, transport, summary, parts=parts,
                          state_change=state_change, binding=binding)
    return value, summary


def test_qualified_pod_in_owned_namespaces_is_admitted():
    transport = _Transport()
    value, summary = _admit(transport)
    assert value["qualification"] == subject.qualify(stock_target(), overlay_pod(), "engine")
    assert value["owned_namespaces"] == [{"name": "run-a", "uid": NAMESPACE_UID}]
    assert subject.valid_admission(value, UID, state_change=True)
    assert not subject.valid_admission(value, UID, state_change=False)
    assert not subject.valid_admission(value, "other-pod", state_change=True)
    detail = summary["stock_overlay_admission"]
    assert detail["admitted"] is True and detail["diagnostic_codes"] == []
    assert detail["admission_sha256"] == sha256_hex(canonical_json(value))
    # One Pod read, then exactly one namespace read of the distinct bound namespaces.
    assert transport.calls == ["verify", ("get", "namespaces", "run-a", "-o", "json")]


def test_reader_class_admission_reads_no_namespace():
    transport = _Transport(namespaces=[])
    value, _ = _admit(transport, state_change=False)
    assert value["owned_namespaces"] == [] and value["state_change"] is False
    assert subject.valid_admission(value, UID, state_change=False)
    assert transport.calls == ["verify"]


@pytest.mark.parametrize("variant", ["no-label", "label-false", "uid", "terminating", "one-of-two"])
def test_state_change_needs_every_bound_namespace_owned(variant):
    namespaces = [_namespace("run-a", NAMESPACE_UID), _namespace("run-b", OTHER_UID)]
    target_row = namespaces[1] if variant == "one-of-two" else namespaces[0]
    if variant == "no-label":
        target_row["metadata"]["labels"] = {}
    elif variant == "label-false":
        target_row["metadata"]["labels"][subject.OWNED_LABEL] = "false"
    elif variant == "uid":
        target_row["metadata"]["uid"] = OTHER_UID
    elif variant == "terminating":
        target_row["metadata"]["deletionTimestamp"] = "2026-12-04T00:00:00Z"
    else:
        target_row["metadata"]["labels"] = {"guard.run": "run-b"}
    transport = _Transport(namespaces=namespaces, routed=True)
    value, summary = _admit(transport)
    assert value is None
    assert summary["stock_overlay_admission"]["diagnostic_codes"] == [subject.NAMESPACE_NOT_OWNED]
    assert summary["stock_overlay_admission"]["admitted"] is False
    # The routed binding names both namespaces; Gateway and external probe count as roles.
    assert transport.calls[-1] == ("get", "namespaces", "run-a", "run-b", "-o", "json")


def test_missing_namespace_is_unavailable_not_owned():
    transport = _Transport(namespaces=[_namespace("run-a", NAMESPACE_UID)], routed=True)
    value, summary = _admit(transport)
    assert value is None
    assert summary["stock_overlay_admission"]["diagnostic_codes"] == ["STOCK_OVERLAY_NAMESPACE_UNAVAILABLE"]


def test_undeclared_target_is_refused_before_any_read():
    transport = _Transport()
    undeclared = stock_target()
    del undeclared["guard_sensor_overlay"]
    value, summary = _admit(transport, target=undeclared)
    assert value is None and transport.calls == []
    assert summary["stock_overlay_admission"]["diagnostic_codes"] == ["SENSOR_OVERLAY_UNDECLARED"]


def test_changed_pod_or_other_pod_uid_is_refused_before_the_namespace_read():
    changed = overlay_pod()
    changed["spec"]["containers"][0]["env"][0]["value"] = "0"
    transport = _Transport(pod=changed)
    value, summary = _admit(transport)
    assert value is None and transport.calls == ["verify"]
    assert "SENSOR_OVERLAY_STOCK_ENV_CHANGED" in summary["stock_overlay_admission"]["diagnostic_codes"]
    transport = _Transport()
    transport.binding["engine"]["pod_uid"] = OTHER_UID
    value, summary = _admit(transport)
    assert value is None
    assert summary["stock_overlay_admission"]["diagnostic_codes"] == ["SENSOR_OVERLAY_TARGET_POD_CHANGED"]


def test_lab_target_takes_the_unchanged_path():
    summary = {}
    assert subject.admit({"lab": True}, _Transport(), summary) is None and summary == {}
    assert subject.recheck_admission(None, {"lab": True}, _Transport(), summary) is True


def test_sensorless_caller_admits_with_no_part():
    value, _ = _admit(_Transport(), parts=frozenset())
    assert value["parts"] == [] and subject.valid_admission(value, UID, state_change=True)


def test_recheck_is_a_gap_code_only():
    transport = _Transport()
    value, summary = _admit(transport)
    assert subject.recheck_admission(value, stock_target(), transport, summary) is True
    assert summary["stock_overlay_admission"]["recheck_verified"] is True and summary["diagnostic_codes"] == []
    transport.pod["spec"]["containers"][0]["env"].append({"name": "EXAMPLE_EXTRA", "value": "1"})
    assert subject.recheck_admission(value, stock_target(), transport, summary) is False
    assert summary["stock_overlay_admission"]["recheck_verified"] is False
    assert summary["diagnostic_codes"] == [subject.RECHECK_UNVERIFIED]


# --- transports: `lab: false` only with a valid admission ------------------------------------


def _document(pod_uid, *, state_change):
    qualification = {"schema": subject.SCHEMA, "target_sha256": "a" * 64, "overlay_sha256": "b" * 64,
                     "stock_container_sha256": "c" * 64, "pod_uid": pod_uid, "excluded_mounts": []}
    return {"schema": subject.ADMISSION_SCHEMA, "qualification": qualification,
            "qualification_sha256": sha256_hex(canonical_json(qualification)), "parts": ["lifecycle"],
            "state_change": state_change,
            "owned_namespaces": [{"name": "run-a", "uid": NAMESPACE_UID}] if state_change else []}


def _no_runner(*args, **kwargs):
    pytest.fail("a transport constructor read Kubernetes")


@pytest.fixture
def stock_http():
    from tests.test_kubernetes_request_binding import env, target
    environment = env()
    value = target(environment)
    value["lab"] = False
    return value, environment


def test_initialization_transport_needs_a_reader_class_admission(stock_http):
    from guard.runtime.kubernetes_initialization import KubernetesInitializationHTTP
    target, env = stock_http
    pod_uid = target["kubernetes"]["engine"]["pod_uid"]
    with pytest.raises(KubernetesBindingError):
        KubernetesInitializationHTTP(target, env, runner=_no_runner)
    for document in (None, _document("other", state_change=False), _document(pod_uid, state_change=True)):
        with pytest.raises(KubernetesBindingError):
            KubernetesInitializationHTTP(target, env, runner=_no_runner, stock_admission=lambda base, d=document: d)
    seen = []
    transport = KubernetesInitializationHTTP(target, env, runner=_no_runner,
                                             stock_admission=lambda base: seen.append(base) or _document(pod_uid, state_change=False))
    assert seen == [transport.base]
    report = transport.report()
    assert report["target_class"] == "stock_sensor_overlay" and report["producer_authenticated"] is False
    assert report["stock_admission_sha256"] == sha256_hex(canonical_json(_document(pod_uid, state_change=False)))


def test_profiler_transport_needs_a_state_change_admission_and_keeps_the_trace_fault_lab_only(stock_http):
    from guard.runtime.kubernetes_profiler_control import KubernetesProfilerControlHTTP
    target, env = stock_http
    pod_uid = target["kubernetes"]["engine"]["pod_uid"]
    with pytest.raises(KubernetesBindingError):
        KubernetesProfilerControlHTTP(target, env, duration=60, runner=_no_runner)
    with pytest.raises(KubernetesBindingError):
        KubernetesProfilerControlHTTP(target, env, duration=60, runner=_no_runner,
                                      stock_admission=lambda bound: _document(pod_uid, state_change=False))
    transport = KubernetesProfilerControlHTTP(target, env, duration=60, runner=_no_runner,
                                              stock_admission=lambda bound: _document(pod_uid, state_change=True))
    assert transport.report()["stock_admission_sha256"] == sha256_hex(canonical_json(_document(pod_uid, state_change=True)))
    with pytest.raises(KubernetesBindingError):
        transport.trace_fault("ab" * 16, "arm")


def test_stored_transport_refuses_a_stock_target_without_admission():
    from guard.runtime.kubernetes_stored_responses import KubernetesStoredResponsesHTTP
    from tests.test_a1_stored_responses_product import KEY_A, KEY_B, scope_value
    from tests.test_kubernetes_routes import inputs as route_inputs
    env, target = route_inputs()
    target["lab"] = False
    with pytest.raises(KubernetesBindingError):
        KubernetesStoredResponsesHTTP(target, env, scope=scope_value(), credentials={"A": KEY_A, "B": KEY_B},
                                      runner=_no_runner)


# --- executors ------------------------------------------------------------------------------


def _stock(target):
    stock = stock_target()
    target.update(lab=False, **{key: deepcopy(stock[key]) for key in OVERLAY_KEYS})
    return target


class _Admission:
    """Patched `admit` / `recheck_admission`: the Pod facts of these fakes are not an overlay Pod."""

    def __init__(self, monkeypatch, *, owned=True):
        self.calls, self.rechecks, self.owned = [], [], owned
        monkeypatch.setattr(subject, "admit", self.admit)
        monkeypatch.setattr(subject, "recheck_admission", self.recheck)

    def admit(self, target, transport, summary, *, parts=subject.READER_PARTS, state_change=False, binding=None):
        binding = transport.binding if binding is None else binding
        self.calls.append({"parts": parts, "state_change": state_change,
                           "roles": sorted(role for role in binding if role in subject.OWNED_ROLES)})
        if not self.owned:
            summary["stock_overlay_admission"] = {"admitted": False, "diagnostic_codes": [subject.NAMESPACE_NOT_OWNED]}
            return None
        summary["stock_overlay_admission"] = {"admitted": True, "diagnostic_codes": []}
        return _document(binding["engine"]["pod_uid"], state_change=state_change)

    def recheck(self, document, target, transport, summary, *, binding=None):
        self.rechecks.append(document)
        summary["stock_overlay_admission"]["recheck_verified"] = True
        return True


def _profiler(tmp_path, external, monkeypatch, *, owned=True, owned_fault=False, mode="normal", covered=True,
              node_image=None):
    from guard.executors import kubernetes_profiler_control as product
    from guard.runtime.kubernetes_profiler_control import KubernetesProfilerControlHTTP
    from tests import test_kubernetes_profiler_control as fixture
    from tests.builders import environment
    measured = environment(engine={"name": "vllm", "version": "0.31.0", "image_digest": fixture.http_env().engine.image_digest},
                           model={"id": "EXAMPLE-repository-id", "revision": "EXAMPLE-revision"}, origin=DataOrigin.MEASURED)
    monkeypatch.setattr(fixture, "http_env", lambda: measured)
    env, world, cfg, values = fixture.inputs(tmp_path, external, monkeypatch, mode)
    if node_image is not None:
        cfg["node_image_verification"] = node_image
    _stock(world.target)
    Path(cfg["target"]).write_bytes(canonical_json(world.target))
    values["profiler_target_sha256"] = sha256_hex(canonical_json(world.target))
    if owned_fault:
        cfg["owned_trace_fault"] = True
        values["profiler_case"] = "prepared-stop-failure"
    admission = _Admission(monkeypatch, owned=owned)
    events = []

    class Transport(KubernetesProfilerControlHTTP):
        # The EXAMPLE kubectl is injected here so the executor itself runs without a runner.
        def __init__(self, target, env, **kwargs):
            kwargs["runner"] = world.runner
            super().__init__(target, env, **kwargs)

    class Reader:
        def __init__(self, target, env, prepared, **kwargs):
            events.append(("reader", kwargs.get("overlay_qualification"), kwargs.get("node_image_verification")))
            self.binding = {"engine": world.target["kubernetes"]["engine"]}

        def snapshot(self): return {}

        def seal_session(self):
            events.append(("seal",))
            return {"sealed": True}

        def report(self): return {}

    def capture(*args):
        events.append(("capture", args[3:]))
        return world.packet()

    monkeypatch.setattr(product, "KubernetesProfilerControlHTTP", Transport)
    monkeypatch.setattr(product, "KubernetesLifecycleReader", Reader)
    # The own-row deadline and the exit-closed rule are covered in tests/test_lif14_stock_coverage.py.
    monkeypatch.setattr(product, "checkpoint_covered", lambda packet, trials: covered and packet is not None)
    executor = product.KubernetesProfilerControlExecutor(cfg)
    monkeypatch.setattr(executor, "_capture", capture)
    from types import SimpleNamespace
    check = SimpleNamespace(id="LIF-14", collection_profile=product.PROFILE)
    return executor, check, env, values, world, admission, events


def test_lif14_stock_target_runs_under_the_admission_without_seal(tmp_path, external, monkeypatch):  # noqa: F811
    from guard.executors import kubernetes_profiler_control as product
    executor, check, env, values, world, admission, events = _profiler(tmp_path, external, monkeypatch)
    draft = executor.run(check, env, values, None, tmp_path / "work")
    assert admission.calls == [{"parts": subject.READER_PARTS, "state_change": True, "roles": ["engine", "probe"]}]
    reader, = [row for row in events if row[0] == "reader"]
    assert reader[1] == _document(world.target["kubernetes"]["engine"]["pod_uid"], state_change=True)["qualification"]
    # Sealing is a state change refused on a stock target (D3): checkpoint captures only.
    assert ("seal",) not in events
    assert [row[1] for row in events if row[0] == "capture"] and all(
        row[1] == (True,) for row in events if row[0] == "capture")
    assert len(admission.rechecks) == 1
    assert world.execs  # The fixed sequence really went through the injected kubectl.
    # D4: no profiler config on the overlay; recorded as a cause, PASS stays closed.
    missing = draft.observations["profiler_control_missing"].value
    assert product.PROFILER_NOT_DECLARED in missing
    assert product.PROFILER_NOT_DECLARED in draft.observations["activation_missing"].value
    assert draft.observations["activation_scope_complete"].value is False
    # No profiler behind the control route: the prepared stop-failure challenge is not attempted.
    assert [row.attempted for row in draft.challenges] == [False]
    # No control route exists: start/stop are not sent, so no stop cleanup error can block the
    # candidate side (13th campaign, 2026-12-04).
    assert not any(code.startswith("PROFILER_CONTROL_STOP") for code in (draft.cleanup_errors or []))
    trials = {row["case_id"]: row for row in draft.observations["profiler_control_trials"].value} \
        if "profiler_control_trials" in draft.observations else {}
    assert all(not trials[slot]["attempted"] for slot in product.CONTROL_PATHS if slot in trials)
    # D4's declared absence is a collection limit once everything else held (2026-12-04 goal: no
    # ABORTED hiding a recorded cause): COMPLETED, the cause kept, the scope incomplete, so the
    # unchanged pack rule fails it for missing evidence.
    assert all(trials[slot]["attempted"] and trials[slot]["normal_shape_verified"]
               for slot in trials if slot not in product.CONTROL_PATHS)
    assert draft.status.value == "COMPLETED" and draft.abort_reason is None
    assert draft.data_origin == DataOrigin.DECLARED
    import json
    artifact = json.loads(draft.artifacts[0].path.read_bytes())
    assert artifact["closure_basis"] == "live_checkpoint" and artifact["stock_target_not_sealed"] is True
    assert artifact["target_class"] == subject.TARGET_CLASS and artifact["transport"]["stock_admission_sha256"]
    assert artifact["declared_profiler_limit"] is True
    assert "node_image_verification" not in artifact
    assert reader[2] is None


def test_lif14_stock_coverage_gap_stays_aborted_with_a_fixed_reason(tmp_path, external, monkeypatch):  # noqa: F811
    from guard.executors import kubernetes_profiler_control as product
    executor, check, env, values, world, admission, events = _profiler(tmp_path, external, monkeypatch, covered=False)
    draft = executor.run(check, env, values, None, tmp_path / "work")
    assert draft.status.value == "ABORTED" and draft.abort_reason == product.OBSERVATION_INCOMPLETE
    missing = draft.observations["activation_missing"].value
    assert product.CHECKPOINT_COVERAGE_UNAVAILABLE in missing and product.PROFILER_NOT_DECLARED in missing
    assert [row.attempted for row in draft.challenges] == [False]
    assert draft.data_origin == DataOrigin.DECLARED


def test_lif14_stock_failed_normal_request_stays_aborted(tmp_path, external, monkeypatch):  # noqa: F811
    from guard.executors import kubernetes_profiler_control as product
    executor, check, env, values, world, admission, events = _profiler(tmp_path, external, monkeypatch,
                                                                     mode="baseline-error")
    draft = executor.run(check, env, values, None, tmp_path / "work")
    assert draft.status.value == "ABORTED" and draft.abort_reason == product.OBSERVATION_INCOMPLETE
    assert "PROFILER_CONTROL_NORMAL_REQUEST_UNAVAILABLE" in draft.observations["activation_missing"].value
    import json
    assert json.loads(draft.artifacts[0].path.read_bytes())["declared_profiler_limit"] is False


def test_lif14_stock_reader_takes_the_node_image_proof(tmp_path, external, monkeypatch):  # noqa: F811
    executor, check, env, values, world, admission, events = _profiler(tmp_path, external, monkeypatch,
                                                                     node_image="local-containerd-v1")
    draft = executor.run(check, env, values, None, tmp_path / "work")
    reader, = [row for row in events if row[0] == "reader"]
    assert reader[2] == "local-containerd-v1"
    import json
    artifact = json.loads(draft.artifacts[0].path.read_bytes())
    # The fake reader reports no proof receipt: recorded as unverified, never claimed.
    assert artifact["node_image_verification"] == {"profile": "local-containerd-v1",
                                                   "node_runtime_image_verified": False, "failure_codes": []}


@pytest.mark.parametrize("value", ["local-k3s-containerd-v1", True, ""])
def test_lif14_node_image_proof_accepts_only_the_local_containerd_profile(tmp_path, external, monkeypatch, value):  # noqa: F811
    executor, check, env, values, world, admission, events = _profiler(tmp_path, external, monkeypatch,
                                                                     node_image=value)
    with pytest.raises(ValueError, match="^PROFILER_CONTROL_CONFIGURATION_INVALID$"):
        executor.run(check, env, values, None, tmp_path / "work")
    assert admission.calls == [] and not world.execs and events == []


def test_lif14_stock_target_without_owned_namespace_sends_nothing(tmp_path, external, monkeypatch):  # noqa: F811
    executor, check, env, values, world, admission, events = _profiler(tmp_path, external, monkeypatch, owned=False)
    with pytest.raises(ValueError, match=subject.NAMESPACE_NOT_OWNED):
        executor.run(check, env, values, None, tmp_path / "work")
    assert admission.calls and not world.execs and events == []


def test_lif14_owned_trace_fault_stays_lab_only(tmp_path, external, monkeypatch):  # noqa: F811
    executor, check, env, values, world, admission, events = _profiler(tmp_path, external, monkeypatch,
                                                                     owned_fault=True)
    with pytest.raises(ValueError, match="^PROFILER_CONTROL_CONFIGURATION_INVALID$"):
        executor.run(check, env, values, None, tmp_path / "work")
    assert admission.calls == [] and not world.calls and events == []


@pytest.mark.parametrize("owned", [True, False])
def test_req06_stock_target_creates_responses_only_in_owned_namespaces(tmp_path, monkeypatch, owned):
    from guard.adapters.vllm import VllmAdapter
    from guard.executors import kubernetes_stored_responses as product
    from tests.test_a1_stored_responses_product import KEY_A, KEY_B, ROLES, inputs
    env, world, values, pack, _ = inputs(tmp_path, origins=["gateway"], operations=["read"])
    _stock(world.t)
    values["stored_target_sha256"] = sha256_hex(canonical_json(world.t))
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(world.t))
    admission = _Admission(monkeypatch, owned=owned)
    executor = product.KubernetesStoredResponsesExecutor({"target": str(path), "roles": ROLES}, runner=world.runner,
                                                         environ={"REQ06_A": KEY_A, "REQ06_B": KEY_B})
    # REQ-06 reads no sensor record; the Gateway and external probe namespaces count as roles.
    expected = [{"parts": frozenset(), "state_change": True,
                 "roles": ["engine", "external_probe", "gateway", "probe"]}]
    if not owned:
        with pytest.raises(ValueError, match=subject.NAMESPACE_NOT_OWNED):
            executor.run(pack.checks["REQ-06"], env, values, VllmAdapter(), tmp_path / "work")
        assert admission.calls == expected and not world.sent
        return
    draft = executor.run(pack.checks["REQ-06"], env, values, VllmAdapter(), tmp_path / "work")
    assert admission.calls == expected and len(admission.rechecks) == 1 and world.sent
    # The PASS conditions stay fixed False: no producer, owner or worker proof on any target.
    for key in ("stored_producer_authenticated", "stored_object_owner_verified", "stored_worker_effect_verified",
                "stored_scope_complete"):
        assert draft.observations[key].value is False
    # An injected kubectl keeps EXAMPLE; a stock target never raises it to MEASURED.
    assert draft.data_origin == DataOrigin.EXAMPLE
