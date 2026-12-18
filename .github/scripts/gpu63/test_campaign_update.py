"""Campaign front step parts that need no cluster (decision A)."""
from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

import campaign_update as front
import stock_capture as stock
from guard.collectors import sensor_chain
from guard.executors.kubernetes_normal_startup_load import sensor_overlay
from tests.builders import environment

ARGV = ["/models", "--tensor-parallel-size", "1"]
SESSION = "ab" * 16
HOSTS = {"sensor-chain": "/run/chain", "lifecycle-assets": "/run/lifecycle", "lifecycle-data": "/run/data",
         "engine-callbacks": "/run/callbacks", "native-input": "/run/native", "native-input-data": "/run/native-data",
         "profiler-traces": "/run/traces"}
PARTS = {"lifecycle": "a" * 64, "engine_callbacks": "b" * 64, "native_input": "c" * 64}


def _stock():
    container = {"name": "engine", "args": list(ARGV), "env": [{"name": "HF_HUB_OFFLINE", "value": "1"}],
                 "volumeMounts": [{"name": "models", "mountPath": "/models", "readOnly": True}]}
    deployment = {"spec": {"template": {"spec": {"containers": [container],
                                                 "volumes": [{"name": "models", "hostPath": {"path": "/m"}}]}}}}
    return deployment, {"launch": {"argv": list(ARGV)}}


def test_sensors_are_added_as_the_declared_overlay_only():
    deployment, metadata = _stock()
    overlay = front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION, profiler=True)
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    # LIF-01 accepts exactly this declaration and compares argv + overlay args.
    env, args = sensor_overlay({"guard_sensor_overlay": overlay})
    assert container["args"] == ARGV + args and metadata["launch"]["argv"] == ARGV
    assert env["PYTHONPATH"] == sensor_chain.pythonpath(PARTS)
    assert {row["name"]: row["value"] for row in container["env"]} == {"HF_HUB_OFFLINE": "1", **env}
    mounts = {row["mountPath"]: row["readOnly"] for row in container["volumeMounts"]}
    assert mounts == {"/models": True, "/guard-sensor-chain": True, "/guard-lifecycle": True,
                      "/guard-lifecycle/data": False, "/guard-lifecycle/engine-callbacks": True,
                      "/guard-native-input": True, "/guard-native-input/data": False,
                      "/guard-profiler-traces": False}
    paths = [row["mountPath"] for row in container["volumeMounts"]]
    assert paths.index("/guard-lifecycle") < paths.index("/guard-lifecycle/engine-callbacks")
    assert json.loads(args[3])["torch_profiler_dir"] == "/guard-profiler-traces/" + SESSION


@pytest.mark.parametrize("damage", ["missing-required", "unknown-mount", "part-without-mount", "relative",
                                    "preset-env", "changed-argv", "part-without-data"])
def test_attachment_refuses_anything_outside_the_closed_overlay(damage):
    deployment, metadata = _stock()
    hosts, parts = dict(HOSTS), dict(PARTS)
    if damage == "missing-required":
        del hosts["profiler-traces"]
    elif damage == "unknown-mount":
        hosts["extra"] = "/run/extra"
    elif damage == "part-without-mount":
        del hosts["native-input"]
    elif damage == "part-without-data":
        del hosts["native-input-data"]
    elif damage == "relative":
        hosts["sensor-chain"] = "run/chain"
    elif damage == "preset-env":
        deployment["spec"]["template"]["spec"]["containers"][0]["env"].append({"name": "PYTHONPATH", "value": "/x"})
    else:
        metadata["launch"]["argv"] = ARGV[:1]
    before = deepcopy(deployment)
    with pytest.raises(ValueError):
        front.attach_sensors(deployment, metadata, hosts, parts, SESSION)
    assert deployment == before


def test_release_profiles_are_the_campaign_composites():
    assert front.campaign_profile("0.31.0").endswith("/38") and front.campaign_profile("0.30.0").endswith("/37")
    assert front.campaign_profile("0.32.0").endswith("/41") and front.campaign_profile("0.33.0").endswith("/42")
    with pytest.raises(ValueError, match="^CAMPAIGN_RELEASE_PROFILE_UNAVAILABLE$"):
        front.campaign_profile("0.7.0")


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def test_handoff_waits_for_the_baseline_marker_then_publishes_the_verified_candidate(tmp_path):
    clock, calls = _Clock(), []

    def sleep(seconds):
        clock.sleep(seconds)
        if clock.now >= 3:
            (tmp_path / "baseline-dispatched.txt").write_text("ATTEMPT\n")

    def start():
        calls.append("start")
        clock.now += 120
        return {"target": b"{}"}

    report = front.handoff(tmp_path, guard_alive=lambda: True, remove_baseline=lambda: calls.append("remove"),
                           start_candidate=start, publish_candidate=lambda c: calls.append(("publish", c["target"])),
                           deadline=1000, clock=clock, sleep=sleep)
    assert calls == ["remove", "start", ("publish", b"{}")]
    assert report["candidate_published"] and report["within_transition_wait"] is True


def test_handoff_stops_without_touching_workloads_when_guard_ends_first(tmp_path):
    clock = _Clock()
    touched = []
    report = front.handoff(tmp_path, guard_alive=lambda: False, remove_baseline=lambda: touched.append(1),
                           start_candidate=lambda: touched.append(2), publish_candidate=lambda c: touched.append(3),
                           deadline=1000, clock=clock, sleep=clock.sleep)
    assert touched == [] and report["stopped_before_marker"] and not report["baseline_dispatched"]


def test_a_late_candidate_is_reported_outside_the_transition_wait(tmp_path):
    (tmp_path / "baseline-dispatched.txt").write_text("ATTEMPT\n")
    clock = _Clock()

    def start():
        clock.now += front.TRANSITION_WAIT_SECONDS + 1

    report = front.handoff(tmp_path, guard_alive=lambda: True, remove_baseline=lambda: None, start_candidate=start,
                           publish_candidate=lambda c: None, deadline=1000, clock=clock, sleep=clock.sleep)
    assert report["within_transition_wait"] is False


def test_publish_is_atomic_and_readable(tmp_path):
    path = tmp_path / "candidate-target.json"
    front.publish(path, b'{"a": 1}')
    assert path.read_bytes() == b'{"a": 1}' and oct(path.stat().st_mode & 0o777) == "0o644"
    assert not list(tmp_path.glob(".*.partial"))


def test_stock_checks_see_the_stock_pod_under_the_declared_overlay():
    deployment, metadata = _stock()
    original = deepcopy(deployment["spec"]["template"])
    front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION, profiler=True)
    template = deployment["spec"]["template"]
    assert stock.strip_sensor_overlay(template, None) is template
    assert stock.strip_sensor_overlay(template, metadata["sensor_overlay"]) == original
    assert metadata["sensor_overlay"]["declaration"]["schema"] == "guard-sensor-overlay/1"


@pytest.mark.parametrize("change", ["extra-env", "dropped-arg", "moved-mount", "other-host"])
def test_anything_beyond_the_declared_overlay_still_fails_the_stock_checks(change):
    deployment, metadata = _stock()
    front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION, profiler=True)
    template = deployment["spec"]["template"]
    container = template["spec"]["containers"][0]
    if change == "extra-env":
        container["env"].append({"name": "LD_PRELOAD", "value": "/x.so"})
    elif change == "dropped-arg":
        container["args"].pop()
    elif change == "moved-mount":
        container["volumeMounts"][-1]["readOnly"] = True
    else:
        template["spec"]["volumes"][-1]["hostPath"]["path"] = "/elsewhere"
    with pytest.raises(ValueError, match="^MAIN_SENSOR_OVERLAY_CHANGED$"):
        stock.strip_sensor_overlay(template, metadata["sensor_overlay"])


@pytest.mark.parametrize("change", [None, "other-class", "dropped-middleware", "repeated", "moved-before-argv"])
def test_the_stock_checks_remove_exactly_the_two_middleware_arguments(change):
    # 2026-12-04: the campaign overlay appends `--middleware guard_lifecycle_sensor.Middleware` only.
    deployment, metadata = _stock()
    original = deepcopy(deployment["spec"]["template"])
    front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION, middleware=True)
    template = deployment["spec"]["template"]
    container = template["spec"]["containers"][0]
    assert container["args"] == ARGV + front.middleware_args() and metadata["sensor_overlay"]["args"] == front.middleware_args()
    if change is None:
        assert stock.strip_sensor_overlay(template, metadata["sensor_overlay"]) == original
        return
    if change == "other-class":
        container["args"][-1] = "other.Middleware"
    elif change == "dropped-middleware":
        del container["args"][-2:]
    elif change == "repeated":
        container["args"] += front.middleware_args()
        container["args"][-1] = "other.Middleware"
    else:
        container["args"] = front.middleware_args() + list(ARGV)
    with pytest.raises(ValueError, match="^MAIN_SENSOR_OVERLAY_CHANGED$"):
        stock.strip_sensor_overlay(template, metadata["sensor_overlay"])


def test_a_declared_environment_matches_only_the_same_recorded_facts():
    declared = environment(id="ENV-DECLARED", engine={"name": "vllm", "version": "0.31.0"})
    observed = environment(id="ENV-OBSERVED", engine={"name": "vllm", "version": "0.31.0"})
    other = environment(id="ENV-OTHER", engine={"name": "vllm", "version": "0.30.0"})
    assert stock.same_environment(declared, observed) and not stock.same_environment(declared, other)


def test_callback_manifests_bind_each_version_session_env_and_target(tmp_path):
    from guard.executors import cache_timing_group as group
    from guard.executors import engine_callback_projection as projection
    from guard.models import canonical_json, sha256_hex
    cases = front.callback_cases(tmp_path / "cases")
    env = environment(id="ENV-SIDE", engine={"name": "vllm", "version": "0.31.0"})
    target = {"lab": False, "kubernetes": {"run_id": "run"}, "guard_sensor_overlay": {"schema": "guard-sensor-overlay/1"}}
    written = []

    def write(path, raw):
        written.append(path.relative_to(tmp_path / "out").as_posix())
        path.write_bytes(raw)

    paths = front.callback_manifests({"session": SESSION}, env, target, cases, tmp_path / "out", write=write)
    assert set(paths) == set(front.CALLBACK_CHECKS) == {"REQ-17", "REQ-18"}
    # The group's parts exist before the group manifest that names them.
    assert written == ["REQ-17/part-1.json", "REQ-17/part-2.json", "REQ-17/manifest.json", "REQ-18/manifest.json"]
    for check, path in paths.items():
        manifest = json.loads(path.read_bytes())
        assert manifest["session"] == SESSION and manifest["target_sha256"] == sha256_hex(canonical_json(target))
        assert manifest["environment_ref"] == env.ref().model_dump(mode="json")
    timing = json.loads(paths["REQ-17"].read_bytes())
    assert timing["schema"] == group.SCHEMA and len(group.load_parts(timing, paths["REQ-17"].parent)) == group.PARTS
    assert json.loads(paths["REQ-18"].read_bytes())["schema"] == projection.SCHEMA


def test_both_versions_get_identical_callback_cases(tmp_path):
    first, second = front.callback_cases(tmp_path / "a"), front.callback_cases(tmp_path / "b")
    assert first == second and len(first["REQ-17"]) == 2


def test_a_missing_cilium_agent_leaves_plt07_its_own_gap_and_keeps_the_target():
    result = {}
    target = {"lab": False, "kubernetes": {}}
    augment = front.cilium_agent_pin(stock, "/nonexistent-kubeconfig", "baseline", result)
    assert augment(target, None) is target and "cilium_agent" not in target
    assert set(result["plt07_cilium_errors"]) == {"baseline"}


def _binding(role, digit, ip):
    return {"namespace": "run-a", "namespace_uid": "1" * 8 + "-1111-1111-1111-" + "1" * 12, "pod": "record-" + role,
            "pod_uid": f"{digit * 8}-{digit * 4}-{digit * 4}-{digit * 4}-{digit * 12}", "container": role,
            "container_id": "containerd://" + digit * 64, "image": "docker.io/vllm/vllm-openai@sha256:" + "a" * 64,
            "image_id": "sha256:" + "b" * 64, "restart_count": 0, "node": "node-a", "pod_ip": ip,
            "started_at": "2026-12-01T00:00:00Z"}


def test_lab_receivers_are_plain_owned_pods_without_gpu_or_writable_mounts():
    pods = front.record_pods(stock, "run-a", "docker.io/vllm/vllm-openai@sha256:" + "a" * 64,
                             {"collector": "/h/collector", "sink": "/h/sink"})
    assert [pod["metadata"]["labels"]["app"] for pod in pods] == ["record-collector", "record-sink"]
    for pod in pods:
        container, = pod["spec"]["containers"]
        assert container["imagePullPolicy"] == "Never" and "nvidia.com/gpu" not in json.dumps(container["resources"])
        assert container["volumeMounts"] == [{"name": "record-transport", "mountPath": "/guard-record-transport",
                                              "readOnly": True}]
        assert container["securityContext"]["runAsNonRoot"] and pod["spec"]["automountServiceAccountToken"] is False
    compile(front.RECORD_SERVER, "record-server", "exec")
    policies = front.record_network_policies(stock, "run-a")
    assert set(policies) == {"record-engine-egress", "record-collector-ingress", "record-collector-egress",
                             "record-sink-ingress"}


def test_front_step_record_declaration_is_what_plt09_accepts(tmp_path):
    from types import SimpleNamespace
    from guard.executors import record_transport
    from guard.executors.kubernetes_record_transport import declared_transport
    collector, sink = _binding("collector", "3", "10.0.0.3"), _binding("sink", "4", "10.0.0.4")
    fake = SimpleNamespace(owned_namespace=lambda *_: {"metadata": {}},
                           read=lambda *args: {"role": args[-1]},
                           inputs=SimpleNamespace(_binding=lambda pod, namespace, role: {"collector": collector,
                                                                                         "sink": sink}[role]))
    declared = front.record_transport_declaration(fake, "/kubeconfig", "run-a", "uid")
    engine = _binding("engine", "2", "10.0.0.2")
    target = {"lab": False, "kubernetes": {"context": "owned", "engine": engine}, "record_transport": declared}
    bindings, segments = declared_transport(target)
    assert set(bindings) == {"engine", "collector"} and "sink" not in bindings
    names = ["engine-collector", "collector-sink"]
    assert record_transport._segments({"record_segments": segments}, names) == segments
    assert [row["host"] for row in segments] == ["10.0.0.3", "10.0.0.4"]
    assert all(row["client_cert"].startswith("/guard-record-transport/") for row in segments)


def test_front_step_runs_end_to_end_with_the_cluster_replaced(tmp_path, monkeypatch):
    """Real sensor assets, rendered Pods, stock checks, ENV declaration, campaign TOML and handoff.

    Only kubectl/GPU/model custody and `guard update` itself are replaced. The fake
    `observe` runs the real stock Pod check on the sensor-carrying Deployment.
    """
    import os
    import time as clock
    import uuid
    from types import SimpleNamespace
    from guard import application
    from tools.mvp_versions import versions

    run_root = tmp_path / "runs"
    root = run_root / "campaign-test"
    root.mkdir(parents=True)
    monkeypatch.setattr(stock, "RUN_ROOT", run_root)
    # Root and the engine user only for the front step itself; product owner checks keep the real uid.
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.geteuid, fake_os.chown = (lambda: 0), (lambda *args, **kwargs: None)
    monkeypatch.setattr(front, "os", fake_os)
    monkeypatch.setenv("BYUL_SESSION_DEADLINE", "2099-01-01T00:00:00Z")
    for name in front.ROLE_KEY_ENV.values():  # execute() sets these in-process; restore them afterwards.
        monkeypatch.setenv(name, "")
    monkeypatch.setattr(front, "ROLLOUT_SECONDS", 1)
    releases = versions()
    monkeypatch.setattr(stock, "preflight", lambda reference: ({}, releases))
    monkeypatch.setattr(stock, "require_model", lambda *args: {"files": []})
    monkeypatch.setattr(stock, "verify_host", lambda *args: ("owned-context", {"GPU-1"}))
    monkeypatch.setattr(stock, "source_provenance", lambda *args: {})
    created, removed = [], []

    def create(kubeconfig, document):
        created.append(document)
        return {"metadata": {"uid": str(uuid.uuid4())}}

    monkeypatch.setattr(stock, "create", create)
    monkeypatch.setattr(stock, "kube", lambda *args, **kwargs: b"")
    monkeypatch.setattr(stock, "default_service_account", lambda *args, **kwargs: str(uuid.uuid4()))
    monkeypatch.setattr(stock, "add_network_policy", lambda *args: None)
    monkeypatch.setattr(stock, "verify_network", lambda *args, **kwargs: {"deny_all_verified": True})
    monkeypatch.setattr(stock, "owned_namespace", lambda *args, **kwargs: {"metadata": {}})

    def read(kubeconfig, *args):
        if "-l" in args:  # The running engine Pod the lab Gateway points at.
            return {"items": [{"status": {"podIP": "10.0.0.9"}}]}
        if args[-1] == "pods":  # Workloads removed: the namespace is empty.
            return {"items": []}
        raise ValueError("NO_CLUSTER")  # Single Pod reads (PLT-09 senders) stay unavailable.

    monkeypatch.setattr(stock, "read", read)

    def cleanup(kubeconfig, namespaces):
        removed.extend(namespaces)
        return {run: "owned_namespace_removed" for run in namespaces}

    monkeypatch.setattr(stock, "cleanup_namespaces", cleanup)

    def observe(kubeconfig, context, run, uid, metadata, probe_name, output, *, declared_environment=None, augment=None):
        deployment, = [doc for doc in created if doc["kind"] == "Deployment" and doc["metadata"]["namespace"] == run]
        # The sensor-carrying engine Pod passes the stock checks once its declared overlay is removed.
        stock._check_pod_spec(deployment["spec"]["template"], "engine", run, metadata["model_host_snapshot"],
                              metadata["launch"], cache=metadata["cache_path"],
                              expected_environment=metadata["stock_environment"], overlay=metadata["sensor_overlay"],
                              chat_template=metadata["chat_template"])
        env = stock.inputs.environment(metadata, inventory=stock.MODEL_INVENTORY, gpu_model="NVIDIA L4",
                                       driver="550.90.07", observed_engine_version=metadata["engine_version"],
                                       external_platform="Linux x86_64")
        env = env.model_copy(update={"runtime": env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})}).seal()
        if declared_environment is not None:
            assert stock.same_environment(declared_environment, env)
            env = declared_environment
        target = {"lab": False, "kubernetes": {"context": context, "run_id": run},
                  "guard_sensor_overlay": deepcopy(metadata["sensor_overlay"]["declaration"])}
        target = augment(target, env)
        env_path = stock.save(output, "environment.json", env.model_dump(mode="json"))
        target_path = stock.save(output, "target.json", target)
        return ({"environment": env, "target": target, "environment_path": env_path, "target_path": target_path,
                 "gpu_devices": ["GPU-1"]}, {"owner": run}, None)

    monkeypatch.setattr(stock, "observe", observe)
    seen = {}

    def execute_update(store, pack, envs, policy, cfg, run_dir, as_of):
        seen["cfg"], seen["envs"] = cfg, envs
        run_dir.mkdir(parents=True)
        (run_dir / "baseline-dispatched.txt").write_text("ATTEMPT\n")
        published = root / "published" / "candidate-target.json"
        deadline = clock.monotonic() + 60
        while not published.exists():
            assert clock.monotonic() < deadline, "candidate target never published"
            clock.sleep(0.05)
        seen["candidate_target"] = json.loads(published.read_bytes())
        return SimpleNamespace(id="RPT-TEST", official=False, to_dict=lambda: {"id": "RPT-TEST"}), False

    monkeypatch.setattr(application, "execute_update", execute_update)
    # The supply window bundles the model reference into its role producer before guard starts.
    (tmp_path / "reference.json").write_text("{}", encoding="utf-8")
    args = SimpleNamespace(root=root, kubeconfig=tmp_path / "kubeconfig", reference=tmp_path / "reference.json",
                           model_root=tmp_path / "model")
    ok = front.execute(args)
    result = json.loads((root / "export" / "result.json").read_bytes())
    assert ok, result
    assert result["report_id"] == "RPT-TEST" and result["phase"] == "report"
    # 2026-12-04: both versions boot with the lifecycle middleware alone; the timing reading condition is recorded.
    middleware = ["--middleware", "guard_lifecycle_sensor.Middleware"]
    conditions = result["sensor_overlay_conditions"]
    assert set(conditions) == set(front.SIDES)
    assert [conditions[side]["version"] for side in front.SIDES] == [releases[side]["version"] for side in front.SIDES]
    for row in conditions.values():
        assert row["args"] == middleware and row["request_path_wrapped_by"] == "guard_lifecycle_sensor.Middleware"
    engines = [doc for doc in created if doc["kind"] == "Deployment"]
    assert len(engines) == 2
    for doc in engines:
        engine_args = doc["spec"]["template"]["spec"]["containers"][0]["args"]
        assert engine_args[-2:] == middleware and "--profiler-config" not in engine_args
        # OBS-09 (2026-12-04): the same request logging launch ends the stock argv, before the overlay.
        assert engine_args[-5:-2] == ["--enable-log-requests", "--max-log-len", "512"]
        engine_env = doc["spec"]["template"]["spec"]["containers"][0]["env"]
        assert [row for row in engine_env if row["name"].startswith("VLLM_") and "LOGGING" in row["name"]] == [
            {"name": name, "value": value} for name, value in stock.request_logging_declaration()["environment"].items()]
        assert not any(row["name"] == "VLLM_LOGGING_CONFIG_PATH" for row in engine_env)
        # REQ-06 (DECISIONS 2026-12-09 A): both versions run with the stored Responses switch on.
        assert [row for row in engine_env if row["name"] == "VLLM_ENABLE_RESPONSES_API_STORE"] == [
            {"name": "VLLM_ENABLE_RESPONSES_API_STORE", "value": "1"}]
    cfg = seen["cfg"]
    assert cfg["update"]["transition_timeout"] == front.TRANSITION_WAIT_SECONDS == 600
    assert cfg["update"]["kubernetes_candidate_binding"] == "after_baseline"
    # REQ-07 runs its full challenge with one shared observed-token ceiling for both versions.
    assert front.REQ07_PROBE_TOKEN_BUDGET == 65536
    assert cfg["check_config"]["REQ-07"] == {"max_total_probe_tokens": 65536}
    assert all("REQ-07" not in cfg["sides"][side].get("check_config", {}) for side in front.SIDES)
    for side in front.SIDES:
        checks = cfg["sides"][side]["check_config"]
        # The lifecycle sensor is attached again (2026-12-03 D1): every shared member gets the prepared.
        assert checks["LIF-10"]["prepared"].endswith(f"/{side}/lifecycle-prepared/manifest.json")
        assert checks["REQ-18"]["prepared"].endswith(f"/{side}/engine-callbacks/manifest.json")
        assert cfg["sides"][side]["run_binding"]["OBS-11"]["record_session"]
    # Candidate callback manifests appear before the target and name the published target.
    candidate = seen["candidate_target"]
    for check in front.CALLBACK_CHECKS:
        manifest = json.loads((root / "candidate" / "callback-manifests" / check / "manifest.json").read_bytes())
        from guard.models import canonical_json, sha256_hex
        assert manifest["target_sha256"] == sha256_hex(canonical_json(candidate))
        assert manifest["environment_ref"] == seen["envs"][1].ref().model_dump(mode="json")
    handoff = json.loads((root / "export" / "handoff.json").read_bytes())
    assert handoff["candidate_published"] and handoff["baseline_removed"]
    assert set(result["plt07_cilium_errors"]) == set(front.SIDES) == set(result["plt09_transport_errors"])
    assert set(result["gateway_errors"]) == set(front.SIDES)
    gateways = [doc for doc in created if doc["kind"] == "Pod" and doc["metadata"]["labels"]["app"] == "serving-gateway"]
    assert len(gateways) == 2 and cfg["role_route"]["roles"] == {"general": "GUARD_CAMPAIGN_KEY_GENERAL",
                                                                  "admin": "GUARD_CAMPAIGN_KEY_ADMIN"}
    # OBS-11 failing on the replaced cluster stays its own gap; the run still finishes.
    assert len(result["obs11_errors"]) == 2
    assert set(removed) == {root.name + "-baseline", root.name + "-candidate"}
    record_pods = [doc for doc in created if doc["kind"] == "Pod" and doc["metadata"]["labels"]["app"].startswith("record-")]
    assert len(record_pods) == 4
    # SUP-05·09·11: one startup trace session per version in that version's cache, bound to the
    # confirmed policy; the Pod itself is the stock one (HOME=/cache/home is a stock variable).
    approval = json.loads((root / "export" / "policy.json").read_bytes())["source_document_sha256"]
    sessions = result["startup_trace_sessions"]
    assert set(sessions) == set(front.SIDES) and len(set(sessions.values())) == 2 and "startup_trace_errors" not in result
    for side, session in sessions.items():
        cache = root / "cache" / f"{root.name}-{side}"
        assert (cache / "byul-boot-trace" / session).is_dir()
        profile = json.loads(cache.joinpath(*front.TRACE_SITE, "byul_owned_trace_profile.json").read_bytes())
        assert profile["session"] == session and profile["trial_approval_sha256"] == approval
    # The supply window checks (2026-12-04: SUP-05, SUP-09, SUP-10, SUP-11, SUP-12) drop their normal-only
    # entry and get per-side paired role files instead (published inside the window).
    assert {"SUP-05", "SUP-09", "SUP-10", "SUP-11", "SUP-12"} <= set(front.SUPPLY_WINDOW_CHECKS)
    assert cfg["update"]["supply_window"]["checks"] == sorted(front.SUPPLY_WINDOW_CHECKS)
    # SUP-03·04 (2026-12-04 "남은 PASS 경로 세 갈래를 연다") run before the main checks and keep one
    # closed setting beside their role files: SUP-03 its version's callback manifest, SUP-04 the node proof.
    assert front.SUPPLY_WINDOW_CHECKS[:2] == ("SUP-03", "SUP-04")
    assert cfg["update"]["supply_window"]["mode"] == "phased"
    extras = {"SUP-03": {"callback_prepared"}, "SUP-04": {"node_image_verification"}}
    for check in front.SUPPLY_WINDOW_CHECKS:
        assert check not in cfg["check_config"]
        for side in front.SIDES:
            assert set(cfg["sides"][side]["check_config"][check]) == {"normal", "challenge", *extras.get(check, ())}
            assert cfg["sides"][side]["run_binding"][check]["record_producer"].endswith("producer.pyz")
        if check == "SUP-03":
            for side in front.SIDES:
                assert cfg["sides"][side]["check_config"][check]["callback_prepared"].endswith(
                    f"/{side}/engine-callbacks/manifest.json")
                assert cfg["sides"][side]["check_config"][check]["normal"]["prepared"].endswith("/normal/role-record.json")
        if check == "SUP-04":
            assert all(cfg["sides"][side]["check_config"][check]["node_image_verification"] == "local-containerd-v1"
                       for side in front.SIDES)
    # The SUP-03 role copies exist before any engine boots (empty here: no model files in the test).
    for side in front.SIDES:
        assert (root / "window-copies" / side / "SUP-03" / "normal").is_dir()
    # The callback sensor of each version records supply reads under the model, template and HF roots.
    # HF_HOME (stock /cache/hf) takes precedence over HOME/.cache/huggingface, as supply_roots() documents.
    from guard.adapters import vllm as vllm_adapter
    hf_homes = {row["value"] for doc in created if doc["kind"] == "Deployment"
                for row in doc["spec"]["template"]["spec"]["containers"][0]["env"] if row["name"] == "HF_HOME"}
    assert hf_homes == {"/cache/hf"}
    for side in front.SIDES:
        callback = json.loads((root / side / "engine-callbacks" / "manifest.json").read_bytes())
        assert callback["supply_watch"] is True
        assert callback["supply_roots"] == ["/models", vllm_adapter.CHAT_TEMPLATE_CONTAINER_PATH, *hf_homes]
    # Each version's target declares guard's overlay code by container path and SHA-256 (SUP-04).
    overlay = candidate["guard_overlay_code"]
    assert overlay["schema"] == "guard-overlay-code/1" and overlay["args"] == middleware
    paths = {row["path"] for row in overlay["files"]}
    assert "/guard-sensor-chain/sitecustomize.py" in paths or any(path.endswith("/sitecustomize.py") for path in paths)
    assert {"/cache/home/.local/lib/python3.12/site-packages/" + name for name in front.TRACE_FILES} <= paths
    assert not any("/data/" in path for path in paths if path.startswith("/guard-lifecycle/"))
    for doc in created:
        if doc["kind"] == "Deployment":
            env = doc["spec"]["template"]["spec"]["containers"][0]["env"]
            assert {"name": "HOME", "value": "/cache/home"} in env
            assert {"name": "HF_HOME", "value": "/cache/hf"} in env
            assert not any(row["name"] in {"PYTHONNOUSERSITE", "PYTHONUSERBASE"} for row in env)
    # Both versions launch with the enterprise-approved guard chat template (REQ-07·SUP-03 policy).
    from guard.adapters import vllm
    for doc in created:
        if doc["kind"] == "Deployment":
            args = doc["spec"]["template"]["spec"]["containers"][0]["args"]
            assert args[args.index("--chat-template") + 1] == vllm.CHAT_TEMPLATE_CONTAINER_PATH


def test_the_api_servers_omitted_false_read_only_is_the_same_mount():
    deployment, metadata = _stock()
    original = deepcopy(deployment["spec"]["template"])
    front.attach_sensors(deployment, metadata, HOSTS, PARTS, SESSION, profiler=True)
    live = deepcopy(deployment["spec"]["template"])
    # As read back from Kubernetes (first AWS campaign run, 2026-12-01): `readOnly: false` is omitted.
    for row in live["spec"]["containers"][0]["volumeMounts"]:
        if row.get("readOnly") is False:
            del row["readOnly"]
    assert stock.strip_sensor_overlay(live, metadata["sensor_overlay"]) == original
    live["spec"]["containers"][0]["volumeMounts"][-1]["subPath"] = "x"
    with pytest.raises(ValueError, match="^MAIN_SENSOR_OVERLAY_CHANGED$"):
        stock.strip_sensor_overlay(live, metadata["sensor_overlay"])


def test_executor_failures_keep_only_type_and_code_shaped_messages():
    from types import SimpleNamespace

    class Executor:
        def run(self, check, env, values, adapter, workdir):
            raise ValueError("KUBERNETES_BINDING_INVALID")

        def validate_policy(self, check, values):
            raise KeyError("/secret/path/with token=abc")

    failures = []
    executor = front.watch_executor(Executor(), failures)
    env = SimpleNamespace(engine=SimpleNamespace(version="0.30.0"))
    with pytest.raises(ValueError):
        executor.run(SimpleNamespace(id="REQ-01"), env, {}, None, None)
    with pytest.raises(KeyError):
        executor.validate_policy(SimpleNamespace(id="REQ-03"), {})
    assert failures == [
        {"check_id": "REQ-01", "call": "run", "engine_version": "0.30.0", "type": "ValueError",
         "code": "KUBERNETES_BINDING_INVALID"},
        {"check_id": "REQ-03", "call": "validate_policy", "engine_version": None, "type": "KeyError", "code": None}]


def test_callback_only_overlay_has_no_lifecycle_settings_or_profiler_arguments():
    deployment, metadata = _stock()
    hosts = {"sensor-chain": "/run/chain", "lifecycle-data": "/run/data", "engine-callbacks": "/run/callbacks"}
    overlay = front.attach_sensors(deployment, metadata, hosts, {"engine_callbacks": "b" * 64})
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    env, args = sensor_overlay({"guard_sensor_overlay": overlay})
    assert args == [] and container["args"] == ARGV and set(env) == {"PYTHONPATH"}
    assert {row["mountPath"] for row in container["volumeMounts"]} == {
        "/models", "/guard-sensor-chain", "/guard-lifecycle/data", "/guard-lifecycle/engine-callbacks"}
    with pytest.raises(ValueError, match="^CAMPAIGN_SENSOR_MOUNTS_INVALID$"):
        front.attach_sensors(*_stock(), {"sensor-chain": "/run/chain", "engine-callbacks": "/run/c"},
                             {"engine_callbacks": "b" * 64})


def test_campaign_policy_is_the_confirmed_decision_chain():
    from datetime import datetime, timedelta, timezone
    from guard.models import DataOrigin, PolicyStatus, load_pack
    from tools import campaign_config as campaign
    pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
    checks = campaign.single_gpu_checks(pack)
    policy = front.campaign_policy(pack, checks, datetime.now(timezone.utc) + timedelta(hours=3))
    assert policy.status == PolicyStatus.CONFIRMED and policy.data_origin == DataOrigin.DECLARED
    # The last amendment (2026-12-18 "SGLang 새 정책": SGLang-scoped OBS-09 values) confirms the chain.
    assert policy.confirmed_by == "user" and policy.confirmed_at.isoformat().startswith("2026-12-18")
    assert policy.source_document_sha256 == campaign.enterprise_policy_values(pack, checks)[1]
    # Without an engine the policy keeps the unscoped (vLLM) OBS-09 values; the SGLang pair policy reads the
    # SGLang-scoped ones over the same decision chain (same source digest).
    assert policy.values["OBS-09"]["collector_profile"] == "guard-vllm-native-info-v1"
    sglang = front.campaign_policy(pack, checks, datetime.now(timezone.utc) + timedelta(hours=3), engine="sglang")
    assert sglang.values["OBS-09"] == {"collector_profile": "guard-sglang-request-log-v1",
                                       "required_trusted_fields": ["timestamp", "event"],
                                       "client_request_id_trust": "untrusted_correlation"}
    assert {key: value for key, value in sglang.values.items() if key != "OBS-09"} == {
        key: value for key, value in policy.values.items() if key != "OBS-09"}
    assert sglang.source_document_sha256 == policy.source_document_sha256


def test_main_side_requests_leave_room_for_the_four_before_main_role_pods():
    """Pair run 0.32→0.33: the before-main role Pods stayed Pending beside the main engine (6.03 > 6 CPU)."""
    import supply_window as window
    tokens = {name: name.lower() * 8 for name in front.GATEWAY_PRINCIPALS}
    _, gateway, external = front.gateway_documents(stock, "run-a", "docker.io/library/gw@sha256:" + "a" * 64,
                                                   "10.0.0.9", "test-model", "0.30.0", tokens)
    records = front.record_pods(stock, "run-a", "docker.io/vllm/vllm-openai@sha256:" + "a" * 64,
                                {"collector": "/h/collector", "sink": "/h/sink"})
    for pod in records:
        container, = pod["spec"]["containers"]
        assert container["resources"]["requests"] == {"cpu": "20m", "memory": "32Mi"}  # explicit, not the 200m limit
        assert container["resources"]["limits"] == {"cpu": "200m", "memory": "128Mi"}
    campaign_pods = sum(window.pod_need(pod)[0] for pod in [*records, gateway, external])
    engine = window.cpu_millis(stock.lab.PROFILES["reference"][0])  # the main engine's reference request, unchanged
    engine_probe = 100  # engine-test-probe (gpu_a_aws_lab render)
    assert window.SYSTEM_REQUEST_CPU_M + engine + engine_probe + campaign_pods == window.MAIN_SIDE_REQUEST_CPU_M
    before_pods = len(window.BEFORE_MAIN_CHECKS) * len(window.ROLES)
    before = window.cpu_millis(window.BEFORE_ROLE_RESOURCES["requests"]["cpu"])
    assert window.MAIN_SIDE_REQUEST_CPU_M + before_pods * before <= window.NODE_ALLOCATABLE_CPU_M
    # The earlier shape (500m role request, limits-only record Pods) did not fit: the failure seen on the node.
    assert window.SYSTEM_REQUEST_CPU_M + engine + engine_probe + 2 * 200 + 170 + 500 > window.NODE_ALLOCATABLE_CPU_M


def test_lab_gateway_carries_token_hashes_only_and_points_at_the_engine_pod():
    import hashlib
    tokens = {name: name.lower() * 8 for name in front.GATEWAY_PRINCIPALS}
    config, gateway, external = front.gateway_documents(stock, "run-a", "docker.io/library/gw@sha256:" + "a" * 64,
                                                        "10.0.0.9", "test-model", "0.30.0", tokens)
    text = json.dumps(config)
    assert all(token not in text for token in tokens.values())
    auth = json.loads(config["data"]["auth.json"])
    assert {row["token_sha256"] for row in auth["principals"]} == {
        hashlib.sha256(token.encode()).hexdigest() for token in tokens.values()}
    backend = json.loads(config["data"]["backend.json"])
    assert backend["base_url"] == "http://10.0.0.9:8000" and backend["model_map"] == {"test-model": "test-model"}
    assert json.loads(config["data"]["target.json"])["engine"]["version"] == "0.30.0"
    assert {c["imagePullPolicy"] for c in gateway["spec"]["containers"] + external["spec"]["containers"]} == {"Never"}
    assert gateway["metadata"]["labels"]["app"] == "serving-gateway" and external["metadata"]["labels"]["app"] == "external-test-probe"
    compile(front.GATEWAY_RELAY % (8081, 8080), "relay", "exec")
    roles = front.role_settings({"REQ-01": {"allowed_callers": ["gateway-sa"]}})
    assert roles["direct_route"] == {"gateway-sa": "GUARD_CAMPAIGN_KEY_GENERAL"}
    with pytest.raises(ValueError, match="^CAMPAIGN_ROUTE_PRINCIPALS_UNDECLARED$"):
        front.role_settings({})
    # REQ-01's pack normal control (`allowed`) goes as the policy's caller, not as an extra role.
    assert front.functional_role_settings({"REQ-01": {"allowed_callers": ["gateway-sa"]}}) == {
        "direct_route": {"allowed": "gateway-sa"}}
    with pytest.raises(ValueError, match="^CAMPAIGN_ROUTE_PRINCIPALS_UNDECLARED$"):
        front.functional_role_settings({"REQ-01": {"allowed_callers": ["a", "b"]}})


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_startup_trace_profile_binds_the_reviewed_pins_of_each_release(side):
    import re
    from types import SimpleNamespace
    from guard.adapters.vllm_startup_load import config_parser_profile
    from guard.executors import kubernetes_normal_boot_identity as boot_identity
    from guard.executors import kubernetes_normal_config_parser as parser
    from tools.mvp_versions import versions
    release = versions()[side]
    session = front.trace_session()
    assert re.fullmatch(parser.SESSION, session) and re.fullmatch(r"[A-Z0-9-]{12,80}", session)
    profile = front.startup_trace_profile(release, "9" * 64, session)
    assert profile["session"] == profile["journal_subdirectory"] == session
    assert profile["feature_settings"] == {"normal_phase": "normal-parser"}
    assert profile["trial_approval_sha256"] == "9" * 64
    engine = SimpleNamespace(name="vllm", version=release["version"], image_digest=release["image"], source_commit=None)
    contract = config_parser_profile(SimpleNamespace(engine=engine))
    pins = boot_identity._pinned_sources(release["version"], contract["source_pins"])
    # The trace header lists these pins; the readers compare every one except the model file.
    assert {path: row["sha256"] for path, row in profile["sources"].items()} == {
        path: pin for path, pin in pins.items() if path != boot_identity.MODEL}
    points = {qualname: (path, point) for path, row in profile["sources"].items()
              for qualname, point in row["qualnames"].items()}
    for role, (qualname, path, _) in contract["points"].items():
        assert points[qualname][0] == path and points[qualname][1]["role"] == role
    assert points["PreTrainedConfig._dict_from_json_file"][1] == {
        "role": "config-parser", "path_parameter": "json_file", "approved_path": parser.CONFIG_PATH}
    origin = {"model": "/models", "file": boot_identity.MODEL, "sha256": boot_identity.REVIEWED[release["version"]][1]}
    for role, (qualname, path) in boot_identity.FUNCTIONS.items():
        assert points[qualname] == (path, {"role": role, "model_origin": origin})


def test_startup_trace_is_installed_with_the_pinned_bytes_in_the_stock_home(tmp_path, monkeypatch):
    from pathlib import Path
    import owned_startup_trace
    from guard.executors import kubernetes_normal_config_parser as parser
    from guard.models import sha256_hex
    from tools.mvp_versions import versions
    owners = {}
    monkeypatch.setattr(front.os, "chown", lambda path, uid, gid: owners.__setitem__(Path(path).name, uid))
    cache = tmp_path / "cache"
    (cache / "home").mkdir(parents=True)
    profile = front.startup_trace_profile(versions()["candidate"], "9" * 64, front.trace_session())
    journal = front.install_startup_trace(cache, profile)
    # The executors read exactly this site and journal root inside the engine Pod (/cache is the cache volume).
    site = cache.joinpath(*front.TRACE_SITE)
    assert "/cache/" + "/".join(front.TRACE_SITE) + "/" == parser.SITE
    assert Path("/cache").joinpath(*front.TRACE_SITE, "byul_owned_trace_profile.json") == owned_startup_trace.SITE_PROFILE
    assert Path("/cache", front.TRACE_JOURNALS) == owned_startup_trace.WRITER
    monitor = (site / "owned_startup_trace.py").read_bytes()
    assert monitor == Path(owned_startup_trace.__file__).read_bytes() and sha256_hex(monitor) == parser.MONITOR
    assert (site / "byul_owned_trace.pth").read_bytes() == b"import owned_startup_trace; owned_startup_trace.bootstrap()\n"
    assert sha256_hex((site / "byul_owned_trace.pth").read_bytes()) == parser.BOOTSTRAP
    assert json.loads((site / "byul_owned_trace_profile.json").read_bytes()) == profile
    assert journal == cache / "byul-boot-trace" / profile["session"] and journal.is_dir()
    # The engine user writes its own journals and owns its ~/.local; the trace files stay read-only.
    assert owners == {".local": front.ENGINE_UID, "lib": front.ENGINE_UID, "python3.12": front.ENGINE_UID,
                      profile["session"]: front.ENGINE_UID}
    assert {(site / name).stat().st_mode & 0o777 for name in
            ("owned_startup_trace.py", "byul_owned_trace.pth", "byul_owned_trace_profile.json")} == {0o444}
    with pytest.raises(FileExistsError):
        front.install_startup_trace(cache, profile)
    with pytest.raises(ValueError, match="^CAMPAIGN_STARTUP_TRACE_CHANGED$"):
        front.install_startup_trace(tmp_path / "other", {**profile, "journal_subdirectory": "TRACE-OTHER-SESSION"})


def _source_stock(tmp_path, reply):
    calls = []

    def kube(kubeconfig, *args, limit, timeout):
        # `stock.kube` asks the bounded pipe reader for limit + 1 bytes; that reader allows at most
        # 16 MiB (the 64 MiB bound failed every read in the 11th and 12th campaigns).
        assert limit + 1 <= 16 * 1024 * 1024
        calls.append(args)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def save(directory, name, value):
        (directory / name).write_text(json.dumps(value))

    return calls, SimpleNamespace(kube=kube, strict_json=lambda raw, limit: json.loads(raw), save=save,
                                  diagnostic=lambda error: type(error).__name__ + ":" + str(error))


IMAGE = "docker.io/vllm/vllm-openai@sha256:" + "d" * 64
SOURCE_TARGET = {"kubernetes": {"probe": {"namespace": "run-a", "pod": "probe-a", "container": "probe", "image": IMAGE}}}


def test_image_sources_are_read_from_the_version_probe_pod(tmp_path):
    reply = json.dumps({"schema": "byul-image-sources/1", "python": "3.12.3", "roots": ["/x"],
                        "files": {"vllm/logger.py": {"sha256": "e" * 64, "bytes": 3, "base64": "YWJj"}}}).encode()
    calls, stock = _source_stock(tmp_path, reply)
    assert front.image_sources(stock, "kc", SOURCE_TARGET, tmp_path) is None
    args, = calls
    assert args[:7] == ("-n", "run-a", "exec", "probe-a", "-c", "probe", "--")
    assert args[7:10] == ("python3", "-I", "-B") and json.loads(args[12]) == list(front.IMAGE_SOURCE_PATHS)
    saved = json.loads((tmp_path / "image-sources.json").read_text())
    assert saved["image"] == IMAGE and saved["files"]["vllm/logger.py"]["sha256"] == "e" * 64
    compile(front.IMAGE_SOURCE_PROGRAM, "image-sources", "exec")


def test_image_sources_collect_the_code_selection_surface_files_once():
    # SUP-03·SUP-04: the surface review needs the argument parsers, env switches, plugin loader and
    # middleware application of both releases; the list stays duplicate-free.
    assert set(front.CODE_SELECTION_SOURCE_PATHS) <= set(front.IMAGE_SOURCE_PATHS)
    assert len(set(front.IMAGE_SOURCE_PATHS)) == len(front.IMAGE_SOURCE_PATHS)


def test_image_sources_collect_the_chain_modules_without_captured_030_bytes():
    # requalify-e2a7f4b60bf7: the composite chain loads these on 0.30.0 but no export carried their bytes
    # (unverified /8 pins, the V2 runner observer's install gap, the /23 member modules).
    missing = {"vllm/model_executor/model_loader/default_loader.py", "vllm/v1/core/kv_cache_coordinator.py",
               "vllm/v1/worker/gpu/model_runner.py", "vllm/v1/worker/gpu/states.py",
               "vllm/model_executor/models/qwen2.py"}
    assert missing <= set(front.IMAGE_SOURCE_PATHS)
    assert len(set(front.IMAGE_SOURCE_PATHS)) == len(front.IMAGE_SOURCE_PATHS)


@pytest.mark.parametrize("reply", [ValueError("MAIN_OWNED_PROCESS_UNAVAILABLE"), b'{"schema": "other"}'])
def test_image_source_failure_is_a_diagnostic_not_a_run_failure(tmp_path, reply):
    _, stock = _source_stock(tmp_path, reply)
    assert front.image_sources(stock, "kc", SOURCE_TARGET, tmp_path)
    assert not (tmp_path / "image-sources.json").exists()


def test_the_closed_sensor_mount_list_is_the_products_and_its_flag_is_read_only():
    assert front.SENSOR_MOUNTS is sensor_chain.OVERLAY_MOUNTS
    assert front.REQUIRED_MOUNTS is sensor_chain.REQUIRED_MOUNTS and front.PART_MOUNTS is sensor_chain.PART_MOUNTS
    assert {name for name, (_, read_only) in front.SENSOR_MOUNTS.items() if not read_only} == {
        "lifecycle-data", "native-input-data", "profiler-traces", "worker-security-data"}


def test_the_target_mount_declaration_lets_sup04_exclude_exactly_the_attached_overlay():
    from guard.executors import execution_scope

    deployment, metadata = _stock()
    hosts = {**HOSTS, "record-transport": "/run/transport"}
    # A declared launch command, so the launch comparison runs instead of SUP04_LAUNCH_UNDECLARED.
    deployment["spec"]["template"]["spec"]["containers"][0]["command"] = ["/usr/local/bin/entry"]
    overlay = front.attach_sensors(deployment, metadata, hosts, PARTS, SESSION, profiler=True)
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    assert {row["mountPath"]: row["readOnly"] for row in container["volumeMounts"]}["/guard-record-transport"] is True
    target = {"guard_sensor_overlay": overlay, "guard_sensor_mounts": stock.sensor_mounts_declaration(metadata["sensor_overlay"]),
              "engine": {"command": container.get("command")}, "comparison_config": {"launch": {"argv": list(ARGV)}}}
    assert target["guard_sensor_mounts"]["schema"] == front.SENSOR_MOUNTS_SCHEMA == "guard-sensor-mounts/1"
    # The overlay declaration LIF-01 reads is unchanged.
    assert set(target["guard_sensor_overlay"]) == {"schema", "env", "args"}
    result = execution_scope.analyze(target, {"spec": deployment["spec"]["template"]["spec"]}, "engine")
    excluded = result["guard_sensor_overlay"]["excluded"]
    # The PLT-01·PLT-04 worker probe is not wired into the campaign (open decision 2026-12-06),
    # so its three mounts are never attached and never excluded.
    worker = sensor_chain.PART_MOUNTS["worker_security"]
    assert not worker & {row["name"] for row in container["volumeMounts"]}
    assert [row["name"] for row in excluded["mounts"]] == [name for name in front.SENSOR_MOUNTS if name not in worker]
    assert [row["name"] for row in result["candidates"]["mounts"]] == ["models"]
    assert result["guard_sensor_overlay"]["declared_not_observed"] == [] and result["complete"] is False
    # The lifecycle profiler args and settings env are the overlay too: nothing else is a reason.
    assert excluded["args"] == overlay["args"] and len(overlay["args"]) == 4
    assert [row["name"] for row in excluded["env"]] == ["PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"]
    assert result["reasons"] == [] and result["diagnostic_codes"] == []


MIDDLEWARE = ["--middleware", "guard_lifecycle_sensor.Middleware"]


def test_campaign_overlay_carries_the_lifecycle_middleware_only_and_qualifies_for_reads():
    # 2026-12-04 user decision (replacing the D4 "no middleware" result): the lifecycle part, the
    # profiler-traces mount and `--middleware guard_lifecycle_sensor.Middleware`, no `--profiler-config`.
    # D1/D5: the stock target records the original container; the readers admit exactly this Pod.
    from guard.executors import sensor_overlay_target
    deployment, metadata = _stock()
    template = deployment["spec"]["template"]
    template["spec"]["containers"][0]["command"] = ["/usr/local/bin/entry"]
    original = deepcopy(template)
    hosts = {name: path for name, path in HOSTS.items() if not name.startswith("native-input")}
    parts = {"lifecycle": "a" * 64, "engine_callbacks": "b" * 64}
    overlay = front.attach_sensors(deployment, metadata, hosts, parts, SESSION, middleware=True)
    container = template["spec"]["containers"][0]
    env, args = sensor_overlay({"guard_sensor_overlay": overlay})
    assert args == MIDDLEWARE == overlay["args"] == metadata["sensor_overlay"]["args"]
    assert container["args"] == ARGV + MIDDLEWARE and "--profiler-config" not in container["args"]
    assert set(env) == {"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"}
    assert "/guard-profiler-traces" in {row["mountPath"] for row in container["volumeMounts"]}
    for flags in ({"profiler": True}, {"middleware": True}):
        with pytest.raises(ValueError, match="^CAMPAIGN_SENSOR_MOUNTS_INVALID$"):
            front.attach_sensors(*_stock(), {"sensor-chain": "/run/chain", "lifecycle-data": "/run/data",
                                              "engine-callbacks": "/run/c"}, {"engine_callbacks": "b" * 64}, **flags)
    for value in ("yes", 1, None):
        refused = _stock()
        with pytest.raises(ValueError, match="^CAMPAIGN_SENSOR_MOUNTS_INVALID$"):
            front.attach_sensors(*refused, hosts, parts, SESSION, middleware=value)
        assert refused == _stock()
    # The default call still adds no argument; the profiler form carries the middleware exactly once.
    plain = _stock()
    assert front.attach_sensors(*plain, hosts, parts, SESSION)["args"] == []
    assert plain[0]["spec"]["template"]["spec"]["containers"][0]["args"] == ARGV
    both = front.attach_sensors(*_stock(), hosts, parts, SESSION, profiler=True, middleware=True)["args"]
    assert len(both) == 4 and both[:2] == MIDDLEWARE and both.count("--middleware") == 1
    stock_pod = stock.strip_sensor_overlay(template, metadata["sensor_overlay"])
    assert stock_pod == original
    target = {"lab": False, "guard_sensor_overlay": overlay,
              "guard_sensor_mounts": stock.sensor_mounts_declaration(metadata["sensor_overlay"]),
              "guard_stock_container": sensor_overlay_target.stock_container_record(stock_pod, "engine"),
              "engine": {"command": container["command"]}, "comparison_config": {"launch": {"argv": list(ARGV)}}}
    pod = {"metadata": {"uid": "u"}, "spec": deepcopy(template["spec"])}
    qualification = sensor_overlay_target.qualify(target, pod, "engine")
    assert qualification["excluded_mounts"] == sorted(hosts)
    # The env record keeps names and value hashes only.
    assert [set(row) for row in target["guard_stock_container"]["env"]] == [
        {"name", "value_sha256", "value_from_sha256"}]


@pytest.mark.parametrize("live", ["stock", "extra-env", "gpu-mismatch", "interrupted", "profiler-args", "no-middleware"])
def test_preboot_checks_each_version_with_the_cluster_replaced(tmp_path, monkeypatch, live):
    """The pre-boot readiness check: campaign render and overlay, product qualification, teardown.

    Only kubectl/GPU/model custody are replaced; the lifecycle load marker is stubbed because real
    /37 and /38 journals exist only on the GPU node (its refusals are tested below). The live Pod is
    the created Deployment's template; "extra-env" adds one variable the stock record does not have.
    "gpu-mismatch" binds the engine to another GPU than the host check found (the campaign stops there).
    "interrupted" stands for a SIGTERM (timeout or operator) while the first version is being observed.
    "profiler-args" / "no-middleware" attach another (still LIF-01-closed) argument form than the
    campaign's lifecycle middleware alone (2026-12-04): the pre-boot must not say READY.
    """
    import os
    import uuid
    from guard.executors import sensor_overlay_target
    from tools.mvp_versions import versions

    run_root = tmp_path / "runs"
    root = run_root / "preboot-test"
    root.mkdir(parents=True)
    monkeypatch.setattr(stock, "RUN_ROOT", run_root)
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.geteuid, fake_os.chown = (lambda: 0), (lambda *args, **kwargs: None)
    monkeypatch.setattr(front, "os", fake_os)
    monkeypatch.setenv("BYUL_SESSION_DEADLINE", "2099-01-01T00:00:00Z")
    monkeypatch.setattr(front, "ROLLOUT_SECONDS", 1)
    releases = versions()
    hosts = []
    monkeypatch.setattr(stock, "preflight", lambda reference: ({}, releases))
    monkeypatch.setattr(stock, "require_model", lambda *args: {"files": []})
    monkeypatch.setattr(stock, "verify_host", lambda *args: hosts.append(1) or ("owned-context", {"GPU-1"}))
    monkeypatch.setattr(stock, "source_provenance", lambda *args: {})
    created, removed, pod_uids = [], [], {}

    def create(kubeconfig, document):
        created.append(document)
        return {"metadata": {"uid": str(uuid.uuid4())}}

    monkeypatch.setattr(stock, "create", create)
    monkeypatch.setattr(stock, "kube", lambda *args, **kwargs: b"")
    monkeypatch.setattr(stock, "default_service_account", lambda *args, **kwargs: str(uuid.uuid4()))
    monkeypatch.setattr(stock, "add_network_policy", lambda *args: None)
    monkeypatch.setattr(stock, "verify_network", lambda *args, **kwargs: {"deny_all_verified": True})
    monkeypatch.setattr(stock, "owned_namespace", lambda *args, **kwargs: {"metadata": {}})

    def deployment_of(run):
        deployment, = [doc for doc in created if doc["kind"] == "Deployment" and doc["metadata"]["namespace"] == run]
        return deployment

    def read(kubeconfig, *args):
        run = args[1]
        if "-l" in args:  # The raw engine Pod (the running Deployment template).
            assert args[-1] == "app=" + stock.ROLE_LABELS["engine"]
            spec = deepcopy(deployment_of(run)["spec"]["template"]["spec"])
            if live == "extra-env":
                spec["containers"][0]["env"].append({"name": "EXTRA_FLAG", "value": "1"})
            return {"items": [{"metadata": {"uid": pod_uids.setdefault(run, str(uuid.uuid4()))}, "spec": spec}]}
        if args[-1] == "pods":  # Workloads removed: the namespace is empty.
            return {"items": []}
        raise ValueError("NO_CLUSTER")

    monkeypatch.setattr(stock, "read", read)

    def cleanup(kubeconfig, namespaces):
        removed.extend(namespaces)
        return {run: "owned_namespace_removed" for run in namespaces}

    monkeypatch.setattr(stock, "cleanup_namespaces", cleanup)

    def observe(kubeconfig, context, run, uid, metadata, probe_name, output, *, declared_environment=None, augment=None):
        assert declared_environment is None and augment is None
        if live == "interrupted":
            raise KeyboardInterrupt
        template = deployment_of(run)["spec"]["template"]
        # Same target keys as stock.observe: the stock Pod under the declared overlay.
        stock_engine = stock.strip_sensor_overlay(template, metadata["sensor_overlay"])
        env = stock.inputs.environment(metadata, inventory=stock.MODEL_INVENTORY, gpu_model="NVIDIA L4",
                                       driver="550.90.07", observed_engine_version=metadata["engine_version"],
                                       external_platform="Linux x86_64")
        env = env.model_copy(update={"runtime": env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})}).seal()
        target = {"lab": False,
                  "kubernetes": {"context": context, "run_id": run,
                                 "engine": {"pod_uid": pod_uids.setdefault(run, str(uuid.uuid4()))}},
                  "guard_sensor_overlay": deepcopy(metadata["sensor_overlay"]["declaration"]),
                  "guard_sensor_mounts": stock.sensor_mounts_declaration(metadata["sensor_overlay"]),
                  "guard_stock_container": sensor_overlay_target.stock_container_record(stock_engine, "engine"),
                  "engine": {"command": list(metadata["launch"]["command"])},
                  "comparison_config": {"launch": {"argv": list(metadata["launch"]["argv"])}}}
        target_path = stock.save(output, "target.json", target)
        devices = ["GPU-2"] if live == "gpu-mismatch" else ["GPU-1"]
        return ({"environment": env, "target": target, "target_path": target_path, "gpu_devices": devices},
                {"owner": run}, None)

    monkeypatch.setattr(stock, "observe", observe)
    loaded = []

    def lifecycle_loaded(state, version, **kwargs):
        loaded.append(version)
        assert state["lifecycle_prepared"].is_file() and state["session"]
        return {"expected_profile": front.campaign_profile(version), "files": 1,
                "start_profiles": [front.campaign_profile(version)], "checkpoint_seen": True,
                "callback_files": 0, "codes": []}

    monkeypatch.setattr(front, "lifecycle_loaded", lifecycle_loaded)
    if live in ("profiler-args", "no-middleware"):
        attach = front.attach_sensors

        def other_arguments(*args, profiler=False, middleware=False):
            return attach(*args, profiler=live == "profiler-args", middleware=live == "profiler-args")

        monkeypatch.setattr(front, "attach_sensors", other_arguments)
    args = SimpleNamespace(root=root, kubeconfig=tmp_path / "kubeconfig", reference=tmp_path / "reference.json",
                           model_root=tmp_path / "model", preboot=True)
    if live == "interrupted":
        with pytest.raises(KeyboardInterrupt):
            front.preboot(args)
        result = json.loads((root / "preboot" / "preboot.json").read_bytes())
        # Still a coded failure, and the listed namespace is removed by the finally block.
        assert result["verdict"] == "PREBOOT_FAILED" and result["reason_codes"] == ["PREBOOT_INTERRUPTED"]
        assert result["phase"] == "version-baseline" and result["evidence"] is False
        assert removed == [root.name + "-baseline"]
        assert result["namespace_cleanup"] == {root.name + "-baseline": "owned_namespace_removed"}
        return
    ok = front.preboot(args)
    result = json.loads((root / "preboot" / "preboot.json").read_bytes())
    # A readiness check only: no guard update, no evidence store, never counted as a run.
    assert not (root / "store").exists() and not (root / "update").exists() and not (root / "export").exists()
    for document in [result, *(json.loads(path.read_bytes()) for path in (root / "preboot").glob("preboot-*.json"))]:
        assert document["evidence"] is False and document["measurement"] is False
        assert document["counts_as_run"] is False and document["stored_as_evidence"] is False
        assert document["kind"] == "readiness_check" and document["schema"] == front.PREBOOT_SCHEMA
    # The same Pod as the campaign: lifecycle part, profiler-traces mount and the lifecycle middleware
    # alone (2026-12-04), no profiler config, no Gateway.
    deployments = [doc for doc in created if doc["kind"] == "Deployment"]
    middleware = ["--middleware", "guard_lifecycle_sensor.Middleware"]
    for doc in deployments:
        container = doc["spec"]["template"]["spec"]["containers"][0]
        if live == "profiler-args":
            assert container["args"][-4:-2] == middleware and container["args"][-2] == "--profiler-config"
        elif live == "no-middleware":
            assert "--middleware" not in container["args"]
        else:
            assert "--profiler-config" not in container["args"] and container["args"][-2:] == middleware
            assert container["args"].count("--middleware") == 1
        assert "/guard-profiler-traces" in {row["mountPath"] for row in container["volumeMounts"]}
        assert {"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"} <= {row["name"] for row in container["env"]}
    assert not [doc for doc in created if doc["kind"] == "Pod" and doc["metadata"]["labels"]["app"] == "serving-gateway"]
    baseline, candidate = releases["baseline"]["version"], releases["candidate"]["version"]
    if live == "stock":
        assert ok, result
        assert result["verdict"] == "PREBOOT_READY" and result["reason_codes"] == []
        assert removed == [root.name + "-baseline", root.name + "-candidate"] and loaded == [baseline, candidate]
        assert set(result["namespace_cleanup"].values()) == {"owned_namespace_removed"}
        for version in (baseline, candidate):
            report = json.loads((root / "preboot" / f"preboot-{version}.json").read_bytes())
            assert report["verdict"] == "READY" and report["reason_codes"] == [] and report["boot_ready"]
            assert report["lifecycle"]["expected_profile"] == front.campaign_profile(version)
            assert report["overlay_qualification"]["qualified"] and report["lif01_overlay"] == {"qualified": True, "codes": []}
            sup04 = report["sup04"]
            assert sup04["reasons"] == [] and sup04["diagnostic_codes"] == [] and sup04["declared_not_observed"] == []
            assert sup04["excluded_env"] == ["GUARD_LIFECYCLE_CONFIG", "PYTHONPATH"] and sup04["excluded_args"] == middleware
            assert sup04["code_env"] == [] and sup04["mounts_on_code_path"] == []
            assert "profiler-traces" in sup04["excluded_mounts"] and {"model", "cache"} <= set(sup04["candidate_mounts"])
            assert not set(sup04["excluded_mounts"]) & set(sup04["candidate_mounts"])
            assert report["teardown"] == {"workloads_removed": True, "namespace_cleanup": "owned_namespace_removed",
                                          "gpu_idle": True}
            assert (root / "preboot" / report["side"] / "target.json").is_file()
            # Installed source capture is recorded (bytes or the collection error) and never blocks readiness.
            assert (root / "preboot" / report["side"] / "image-sources-status.json").is_file()
        # Front-step diagnostic (not evidence): both versions' requests run through the middleware.
        conditions = result["sensor_overlay_conditions"]
        assert set(conditions) == set(front.SIDES)
        assert {row["version"] for row in conditions.values()} == {baseline, candidate}
        for row in conditions.values():
            assert row["args"] == middleware and row["request_path_wrapped_by"] == middleware[1]
            assert "LIF-03" in row["applies_to"] and "REQ-17" in row["applies_to"]
    else:
        # The first failed version stops the pre-boot; the other one never boots.
        assert not ok and result["verdict"] == "PREBOOT_FAILED"
        report = json.loads((root / "preboot" / f"preboot-{baseline}.json").read_bytes())
        assert report["verdict"] == "FAILED"
        if live == "extra-env":
            assert not report["overlay_qualification"]["qualified"]
            assert report["overlay_qualification"]["codes"] == ["SENSOR_OVERLAY_STOCK_ENV_CHANGED"]
            assert {"PREBOOT_OVERLAY_UNQUALIFIED", "SENSOR_OVERLAY_STOCK_ENV_CHANGED"} <= set(report["reason_codes"])
        elif live in ("profiler-args", "no-middleware"):
            # The declaration matches the Pod (the readers would admit it), but it is not the campaign's form.
            assert report["overlay_qualification"]["qualified"]
            code = "PREBOOT_PROFILER_ARGUMENTS_PRESENT" if live == "profiler-args" else "PREBOOT_OVERLAY_ARGUMENTS_CHANGED"
            assert report["lif01_overlay"] == {"qualified": False, "codes": [code]}
            assert report["reason_codes"] == [code, "SUP04_EXCLUSION_CHANGED"]
            assert report["sup04"]["excluded_args"] == ([] if live == "no-middleware" else
                                                         result["sensor_overlay_conditions"]["baseline"]["args"])
        else:
            # Only the GPU binding differs from the campaign: the overlay itself still qualifies.
            assert report["reason_codes"] == ["PREBOOT_GPU_BINDING_MISMATCH"]
            assert report["overlay_qualification"]["qualified"]
        assert report["teardown"]["gpu_idle"] and report["teardown"]["workloads_removed"]
        assert report["teardown"]["namespace_cleanup"] == "owned_namespace_removed"
        assert result["versions"][candidate] == {"side": "candidate", "verdict": "NOT_ATTEMPTED",
                                                 "reason_codes": ["PREBOOT_NOT_ATTEMPTED"]}
        assert not (root / "preboot" / f"preboot-{candidate}.json").exists()
        assert removed == [root.name + "-baseline"] and loaded == [baseline]
        assert len(deployments) == 1


def test_lifecycle_load_marker_refuses_missing_or_invalid_journals(tmp_path):
    # The positive path (a real /37 or /38 journal with a live CHECKPOINT) exists only on the GPU node.
    from guard.collectors import lifecycle
    profile = front.campaign_profile("0.31.0")
    prepared = lifecycle.prepare_assets(tmp_path / "prepared", stock.UPDATE.parent, profile=profile)
    journal = tmp_path / "side" / "lifecycle-data" / prepared["session"]
    journal.mkdir(parents=True)
    state = {"lifecycle_prepared": tmp_path / "prepared" / "manifest.json", "folder": tmp_path / "side",
             "session": prepared["session"], "callback": {"session": "c" * 32}}
    waits = []
    report = front.lifecycle_loaded(state, "0.31.0", deadline_seconds=0, sleep=waits.append)
    assert report["codes"] == ["LIFECYCLE_SENSOR_NOT_LOADED"] and report["files"] == 0
    assert report["expected_profile"] == profile and report["checkpoint_seen"] is False
    assert report["callback_files"] == 0 and waits == []
    (journal / "pid-1-1.jsonl").write_bytes(b"not a journal row\n")
    report = front.lifecycle_loaded(state, "0.31.0", deadline_seconds=0, sleep=waits.append)
    assert "LIFECYCLE_RECORDING_INVALID" in report["codes"] and "LIFECYCLE_CHECKPOINT_UNSEEN" in report["codes"]
    assert report["files"] == 1 and report["start_profiles"] == [] and report["checkpoint_seen"] is False
    # The prepared manifest of another release is refused before any journal is read.
    assert front.lifecycle_loaded(state, "0.30.0", deadline_seconds=0)["codes"] == ["LIFECYCLE_PROFILE_MISMATCH"]


def test_lifecycle_load_marker_reads_the_captured_38_api_journal_with_termination_rows(tmp_path, monkeypatch):
    # requalify-e2a7f4b60bf7 (and the 14th campaign's LIF-10 pid 1 `captured: false`): the /38 API-server
    # journal's observer.asgi TERMINATION rows carry the termination member hash. The front step's own
    # parse (the same product parser) keeps that journal; a changed source is still refused by code.
    from guard.collectors import lifecycle
    from guard.executors.lifecycle_capture import canonical_row
    journal_fixture = stock.UPDATE / "tests" / "fixtures" / "lifecycle-campaign38-api-journal" / "pid-1-31434.jsonl"
    raw = journal_fixture.read_bytes()
    header = json.loads(raw.splitlines()[0])["payload"]
    assert header["profile"] == front.campaign_profile("0.31.0")
    prepared = {"profile": header["profile"], "session": header["session"],
                "assets": {"settings.json": {"sha256": header["settings_sha256"]},
                           "guard_lifecycle_sensor.py": {"sha256": header["sensor_sha256"]}}}
    monkeypatch.setattr(lifecycle, "load_prepared", lambda path: deepcopy(prepared))
    journal = tmp_path / "side" / "lifecycle-data" / header["session"]
    journal.mkdir(parents=True)
    (journal / journal_fixture.name).write_bytes(raw)
    state = {"lifecycle_prepared": tmp_path / "manifest.json", "folder": tmp_path / "side",
             "session": header["session"]}
    report = front.lifecycle_loaded(state, "0.31.0", deadline_seconds=0, sleep=lambda seconds: None)
    # Parsed and closed by its own process exit (history only); no live journal here, so no live checkpoint.
    assert report["codes"] == ["LIFECYCLE_CHECKPOINT_UNSEEN"]
    assert report["start_profiles"] == [header["profile"]] and report["closed_normally"] == 1
    lines = raw.splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if json.loads(line)["event"] == "TERMINATION")
    row = json.loads(lines[index])
    row["payload"]["source_sha256"] = header["sensor_sha256"]  # The composite's hash: never the observer's file.
    (journal / journal_fixture.name).write_bytes(b"".join(lines[:index]) + canonical_row(row))
    report = front.lifecycle_loaded(state, "0.31.0", deadline_seconds=0, sleep=lambda seconds: None)
    assert {"LIFECYCLE_RECORDING_INVALID", "TERMINATION_OBSERVER_SOURCE_INVALID"} <= set(report["codes"])


def test_lifecycle_load_marker_retries_until_its_deadline(tmp_path):
    from guard.collectors import lifecycle
    prepared = lifecycle.prepare_assets(tmp_path / "prepared", stock.UPDATE.parent,
                                        profile=front.campaign_profile("0.30.0"))
    state = {"lifecycle_prepared": tmp_path / "prepared" / "manifest.json", "folder": tmp_path / "side",
             "session": prepared["session"]}
    clock = _Clock()
    report = front.lifecycle_loaded(state, "0.30.0", deadline_seconds=5, sleep=clock.sleep, clock=clock)
    assert report["codes"] == ["LIFECYCLE_SENSOR_NOT_LOADED"] and clock.now == 5
    assert report["callback_files"] is None


@pytest.mark.parametrize("ends,codes,closed", [
    # 0.30.0 pre-boot (2026-12-03): six journals, short-lived processes closed by their own exit.
    ([None, "PROCESS_EXIT", "PROCESS_EXIT"], [], 2),
    ([None, "SEGMENT_ROLLOVER"], [], 1),
    # Any other close reason is a sensor failure, and a checkpoint only in a closed journal is not live.
    ([None, "CONTROL_UNAVAILABLE"], ["LIFECYCLE_RECORDING_CLOSED"], 0),
    (["PROCESS_EXIT"], ["LIFECYCLE_CHECKPOINT_UNSEEN"], 1),
])
def test_lifecycle_load_marker_keeps_exited_journals_as_history(tmp_path, monkeypatch, ends, codes, closed):
    from guard.collectors import lifecycle
    from guard.executors import lifecycle_capture, lifecycle_checkpoint
    profile = front.campaign_profile("0.30.0")
    prepared = lifecycle.prepare_assets(tmp_path / "prepared", stock.UPDATE.parent, profile=profile)
    journal = tmp_path / "side" / "lifecycle-data" / prepared["session"]
    journal.mkdir(parents=True)
    for index, end in enumerate(ends):
        (journal / f"pid-{index + 1}-1.jsonl").write_bytes(json.dumps({"end": end}).encode())
    rows = [{"event": "START", "payload": {"profile": profile}}, {"event": "CHECKPOINT"}]

    def parse(raw, manifest):
        assert manifest["session"] == prepared["session"]
        return rows, {"recording_end": json.loads(raw)["end"], "incomplete_final_row": False}

    monkeypatch.setattr(lifecycle_capture, "parse_recording", parse)
    monkeypatch.setattr(lifecycle_checkpoint, "marker", lambda row, session: row["event"] == "CHECKPOINT")
    state = {"lifecycle_prepared": tmp_path / "prepared" / "manifest.json", "folder": tmp_path / "side",
             "session": prepared["session"]}
    report = front.lifecycle_loaded(state, "0.30.0", deadline_seconds=0)
    assert report["codes"] == codes and report["closed_normally"] == closed
    assert report["files"] == len(ends) and report["start_profiles"] == [profile] * len(ends)
    assert report["checkpoint_seen"] is (None in ends)


def _stale_cluster(monkeypatch, namespaces, *, stuck=(), context="owned-context"):
    """A fake cluster for the stale owned-namespace cleanup: the real `cleanup_namespaces` and
    `owned_namespace` run against it (owner labels re-checked by uid, delete, verified gone)."""
    import uuid
    cluster = {}
    for name, labels in namespaces.items():
        cluster[name] = {"metadata": {"name": name, "uid": str(uuid.uuid4()), "labels": dict(labels)}}
    deleted = []

    def kube(kubeconfig, *args, data=None, limit=stock.CAP, timeout=28):
        if args[:4] == ("get", "namespaces", "-l", front.OWNED_SELECTOR):
            owned = [name for name, ns in cluster.items() if ns["metadata"]["labels"].get("byul.lab/owned") == "true"]
            return "".join(f"namespace/{name}\n" for name in owned).encode()
        if args[:2] == ("config", "current-context"):
            return (context + "\n").encode()
        if args[0] == "delete":
            assert args[1] == "namespace"
            deleted.append(args[2])
            if args[2] not in stuck:
                cluster.pop(args[2], None)
            return b""
        if args[:2] == ("get", "namespace") and "--ignore-not-found" in args:
            return json.dumps(cluster[args[2]]).encode() if args[2] in cluster else b""
        raise AssertionError(args)

    def read(kubeconfig, *args):
        if args[:2] == ("get", "namespace") and args[2] in cluster:
            return deepcopy(cluster[args[2]])
        raise ValueError("NO_CLUSTER")

    monkeypatch.setattr(stock, "kube", kube)
    monkeypatch.setattr(stock, "read", read)
    monkeypatch.setattr(stock, "CONTEXT_SHA", stock.sha256_hex(b"owned-context"))
    return cluster, deleted


def _owned(name):
    return {"byul.lab/owned": "true", stock.LABEL: name, "guard.run": name}


def test_stale_owned_namespaces_are_removed_and_nothing_else(monkeypatch):
    cluster, deleted = _stale_cluster(monkeypatch, {
        "campaign-old-baseline": _owned("campaign-old-baseline"),
        "preboot-old-candidate": _owned("preboot-old-candidate"),
        # The retained serving lab is never touched, even if it carried the owned label.
        "serving-lab": {"byul.lab/owned": "true"},
        "kube-system": {},
        "someone-else": {"team": "other"},
    })
    removed = []
    assert front.remove_stale_namespaces(stock, "kubeconfig", removed) is removed
    assert removed == ["campaign-old-baseline", "preboot-old-candidate"] == deleted
    assert set(cluster) == {"serving-lab", "kube-system", "someone-else"}


def test_no_stale_owned_namespace_needs_no_cluster_change(monkeypatch):
    cluster, deleted = _stale_cluster(monkeypatch, {"serving-lab": {}, "kube-system": {}}, context="elsewhere")
    # Nothing to delete: not even the context is needed, and nothing changes.
    assert front.remove_stale_namespaces(stock, "kubeconfig", []) == []
    assert deleted == [] and set(cluster) == {"serving-lab", "kube-system"}


@pytest.mark.parametrize("case", ["stuck", "owner-labels-changed", "other-context"])
def test_unverified_stale_cleanup_stops_before_anything_boots(monkeypatch, case):
    namespaces = {"campaign-a-baseline": _owned("campaign-a-baseline"), "campaign-b-baseline": _owned("campaign-b-baseline")}
    if case == "owner-labels-changed":
        namespaces["campaign-b-baseline"][stock.LABEL] = "campaign-x"
    cluster, deleted = _stale_cluster(monkeypatch, namespaces, stuck={"campaign-b-baseline"} if case == "stuck" else (),
                                      context="elsewhere" if case == "other-context" else "owned-context")
    removed = []
    with pytest.raises(ValueError) as error:
        front.remove_stale_namespaces(stock, "kubeconfig", removed)
    if case == "other-context":
        # Another cluster: nothing is deleted at all.
        assert str(error.value) == "MAIN_OWNED_CLUSTER_CONTEXT_CHANGED"
        assert removed == deleted == [] and set(cluster) == set(namespaces)
        return
    assert str(error.value) == "STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED"
    # The one removed before the failure stays recorded.
    assert removed == ["campaign-a-baseline"] and "campaign-b-baseline" in cluster
    # A namespace whose owner labels changed is refused before any delete.
    assert deleted == (["campaign-a-baseline", "campaign-b-baseline"] if case == "stuck" else ["campaign-a-baseline"])


@pytest.mark.parametrize("gone", [True, False])
def test_a_stale_namespace_that_vanishes_after_the_list_is_skipped(monkeypatch, gone):
    cluster, deleted = _stale_cluster(monkeypatch, {"campaign-a-baseline": _owned("campaign-a-baseline"),
                                                    "campaign-b-baseline": _owned("campaign-b-baseline")})
    real_read = stock.read

    def read(kubeconfig, *args):
        # An earlier timed-out cleanup finishes between the list and the read (or the read fails).
        if args[:3] == ("get", "namespace", "campaign-a-baseline"):
            if gone:
                cluster.pop("campaign-a-baseline", None)
            raise ValueError("NO_CLUSTER")
        return real_read(kubeconfig, *args)

    monkeypatch.setattr(stock, "read", read)
    removed = []
    if gone:
        assert front.remove_stale_namespaces(stock, "kubeconfig", removed) == ["campaign-b-baseline"] == deleted
        assert set(cluster) == set()
        return
    with pytest.raises(ValueError) as error:
        front.remove_stale_namespaces(stock, "kubeconfig", removed)
    # Still there but unreadable: unverified, nothing deleted.
    assert str(error.value) == "STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED"
    assert removed == deleted == [] and "campaign-a-baseline" in cluster


def test_host_check_waits_for_the_gpu_a_stale_engine_held(monkeypatch):
    calls = []

    def verify_host(kubeconfig, releases):
        calls.append(1)
        if len(calls) < 3:
            raise ValueError("MAIN_RETAINED_GPU_ALLOCATION_NOT_IDLE")
        return "owned-context", {"GPU-1"}

    monkeypatch.setattr(front.time, "sleep", lambda seconds: None)
    assert front.release_gpu(SimpleNamespace(verify_host=verify_host), "kubeconfig", {}) == ("owned-context", {"GPU-1"})
    assert len(calls) == 3


@pytest.mark.parametrize("mode", ["preboot", "execute"])
def test_a_stale_namespace_that_stays_stops_the_run_before_the_host_check(tmp_path, monkeypatch, mode):
    import os
    from tools.mvp_versions import versions

    run_root = tmp_path / "runs"
    root = run_root / f"{mode}-test"
    root.mkdir(parents=True)
    monkeypatch.setattr(stock, "RUN_ROOT", run_root)
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.geteuid, fake_os.chown = (lambda: 0), (lambda *args, **kwargs: None)
    monkeypatch.setattr(front, "os", fake_os)
    monkeypatch.setenv("BYUL_SESSION_DEADLINE", "2099-01-01T00:00:00Z")
    releases = versions()
    hosts, created = [], []
    monkeypatch.setattr(stock, "preflight", lambda reference: ({}, releases))
    monkeypatch.setattr(stock, "require_model", lambda *args: {"files": []})
    monkeypatch.setattr(stock, "verify_host", lambda *args: hosts.append(1) or ("owned-context", {"GPU-1"}))
    monkeypatch.setattr(stock, "source_provenance", lambda *args: {})
    monkeypatch.setattr(stock, "create", lambda kubeconfig, document: created.append(document))
    _stale_cluster(monkeypatch, {"campaign-old-baseline": _owned("campaign-old-baseline"),
                                 "campaign-old-candidate": _owned("campaign-old-candidate")},
                   stuck={"campaign-old-candidate"})
    args = SimpleNamespace(root=root, kubeconfig=tmp_path / "kubeconfig", reference=tmp_path / "reference.json",
                           model_root=tmp_path / "model", preboot=mode == "preboot")
    ok = (front.preboot if mode == "preboot" else front.execute)(args)
    assert not ok and hosts == [] and created == []
    if mode == "preboot":
        result = json.loads((root / "preboot" / "preboot.json").read_bytes())
        assert result["verdict"] == "PREBOOT_FAILED" and result["phase"] == "stale-namespaces"
        assert result["reason_codes"] == ["STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED", "PREBOOT_STALE_NAMESPACES_FAILED"]
    else:
        result = json.loads((root / "export" / "result.json").read_bytes())
        assert result["phase"] == "stale-namespaces"
        assert result["diagnostic"] == "STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED" and "report_id" not in result
    assert result["stale_namespaces_removed"] == ["campaign-old-baseline"] and result["namespace_cleanup"] == {}


def test_lifecycle_diagnostics_keep_only_sensor_log_lines_and_path_modes(tmp_path):
    folder = tmp_path / "run" / "baseline"
    (folder / "lifecycle-assets").mkdir(parents=True)
    (folder / "lifecycle-assets" / "settings.json").write_text("{}")
    (folder / "lifecycle-data" / "s1").mkdir(parents=True)

    class Stock:
        calls = []

        def kube(self, kubeconfig, *args, **kwargs):
            self.calls.append(args)
            return (b"INFO model loaded\nguard sensor: install failed: PermissionError\n"
                    b"user prompt text that must not be kept\n")

        def diagnostic(self, error):
            return type(error).__name__

    stock = Stock()
    out = front.lifecycle_diagnostics(stock, "kc", {"run": "r1", "folder": folder, "session": "s1"})
    assert out["engine_log"] == ["guard sensor: install failed: PermissionError"]
    assert stock.calls[0][:4] == ("-n", "r1", "logs", "deployment/serving-engine")
    by_path = {row["path"]: row for row in out["paths"]}
    assert by_path["baseline/lifecycle-assets/settings.json"]["kind"] == "file"
    assert by_path["baseline/lifecycle-data/s1"]["kind"] == "dir"
    assert by_path["baseline/sensor-chain"]["kind"] == "absent"
    assert all(set(row) <= {"path", "kind", "mode", "uid", "gid"} for row in out["paths"])


def test_target_launch_names_the_stock_kubernetes_reference_launch_only_when_it_is_that_launch():
    from guard.adapters import vllm
    metadata = {"launch": {"argv": list(ARGV), "command": list(stock.ENGINE_ENTRYPOINT), "runner": "v1"},
                "max_model_len": 4096,
                "chat_template": {"sha256": vllm.CHAT_TEMPLATE_SHA256, "container_path": vllm.CHAT_TEMPLATE_CONTAINER_PATH}}
    launch = stock.comparison_launch(metadata)
    assert launch["profile"] == vllm.KUBERNETES_REFERENCE_LAUNCH_PROFILE == "k8s-reference-v1"
    assert launch["argv"] == ARGV and launch["max_model_len"] == 4096 and launch["offline_env"] == stock.OFFLINE_ENV
    assert launch["chat_template"]["container_path"] == vllm.CHAT_TEMPLATE_CONTAINER_PATH
    # Never the managed launch's name, and no name for any other entrypoint or runner.
    assert launch["profile"] != "gpu-bounded-v1"
    for change in ({"runner": "v2"}, {"command": ["vllm", "serve"]}, {"runner": None}):
        other = {**metadata, "launch": {**metadata["launch"], **change}}
        assert "profile" not in stock.comparison_launch(other)
    assert "chat_template" not in stock.comparison_launch({**metadata, "chat_template": None})
    assert "request_logging" not in launch and "log_profile" not in launch


LOG_ARGS = ["--enable-log-requests", "--max-log-len", "512"]


def _rendered(tmp_path, release, **options):
    metadata, deployment, _, _ = stock.render_side(tmp_path / "root", "run-logging", release, tmp_path / "model",
                                                   approved_template=True, **options)
    return metadata, deployment


def test_campaign_render_appends_the_same_request_logging_launch_on_both_versions(tmp_path):
    from tools.mvp_versions import versions
    from guard.adapters.vllm import fixed_native_log_profile
    contract = fixed_native_log_profile("request-info-v1")
    declaration = stock.request_logging_declaration()
    assert declaration == {"schema": "guard-request-logging/1", "profile": "request-info-v1", "args": LOG_ARGS,
                           "environment": contract["environment"]}
    added = {}
    for side, release in versions().items():
        plain, plain_deployment = _rendered(tmp_path, release)
        logged, deployment = _rendered(tmp_path, release, request_logging=True)
        assert logged["launch"]["argv"] == plain["launch"]["argv"] + LOG_ARGS
        engine = deployment["spec"]["template"]["spec"]["containers"][0]
        assert engine["args"] == logged["launch"]["argv"] and engine["env"] == logged["stock_environment"]
        assert logged["stock_environment"][:len(plain["stock_environment"])] == plain["stock_environment"]
        rows = logged["stock_environment"][len(plain["stock_environment"]):]
        assert rows == [{"name": name, "value": value} for name, value in contract["environment"].items()]
        assert logged["request_logging"] == declaration and logged["launch"]["env"] == plain["launch"]["env"]
        # The default render is unchanged: no logging arguments, environment or declaration.
        assert "request_logging" not in plain and not set(LOG_ARGS) & set(plain["launch"]["argv"])
        assert not any("LOGGING" in row["name"] for row in plain["stock_environment"])
        assert not any(row["name"] == "VLLM_LOGGING_CONFIG_PATH" for row in logged["stock_environment"])
        assert stock.comparison_launch(logged)["request_logging"] == declaration
        assert "request_logging" not in stock.comparison_launch(plain)
        added[side] = (logged["launch"]["argv"][len(plain["launch"]["argv"]):], rows,
                       stock.comparison_launch(logged)["request_logging"])
    assert added["baseline"] == added["candidate"]


def test_request_logging_needs_a_release_that_spells_it_enable_log_requests(tmp_path):
    from guard.adapters.vllm_release_profiles import release_profile
    old = release_profile("0.7.0")
    assert old["launch"]["request_logging_enable_args"] == []
    with pytest.raises(ValueError, match="^MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED$"):
        _rendered(tmp_path, {"engine": "vllm", "version": "0.7.0", "image": old["images"][0]}, request_logging=True)
    with pytest.raises(ValueError, match="^MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED$"):
        _rendered(tmp_path, {"engine": "vllm", "version": "0.31.0", "image": "vllm/vllm-openai@sha256:" + "0" * 64},
                  request_logging=True)
    with pytest.raises(ValueError, match="^MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED$"):
        from tools.mvp_versions import versions
        _rendered(tmp_path, versions()["candidate"], request_logging="yes")


def test_the_campaign_render_adds_only_the_stored_responses_switch_on_both_versions(tmp_path):
    # DECISIONS 2026-12-09 (REQ-06 A): one environment row, the same on both versions; argv unchanged.
    from tools.mvp_versions import versions
    assert stock.responses_store_declaration() == {"schema": "byul-campaign-responses-store/1",
                                                   "environment": {"VLLM_ENABLE_RESPONSES_API_STORE": "1"}}
    added = {}
    for side, release in versions().items():
        plain, _ = _rendered(tmp_path, release, request_logging=True)
        stored, deployment = _rendered(tmp_path, release, request_logging=True, responses_store=True)
        assert stored["launch"]["argv"] == plain["launch"]["argv"]
        assert stored["stock_environment"][:-1] == plain["stock_environment"]
        added[side] = stored["stock_environment"][-1]
        assert added[side] == {"name": "VLLM_ENABLE_RESPONSES_API_STORE", "value": "1"}
        assert deployment["spec"]["template"]["spec"]["containers"][0]["env"] == stored["stock_environment"]
        assert stored["responses_store"] == stock.responses_store_declaration() and "responses_store" not in plain
        stock._check_pod_spec(deepcopy(deployment["spec"]["template"]), "engine", "run-logging", tmp_path / "model",
                              stored["launch"], cache=stored["cache_path"], expected_environment=stored["stock_environment"],
                              chat_template=stored["chat_template"])
    assert added["baseline"] == added["candidate"]
    with pytest.raises(ValueError, match="^MAIN_RESPONSES_STORE_INVALID$"):
        _rendered(tmp_path, versions()["candidate"], responses_store="1")


@pytest.mark.parametrize("change", [None, "value-from", "other-value", "extra-row", "missing-row"])
def test_the_api_servers_omitted_empty_value_is_the_rendered_empty_value(tmp_path, change):
    from tools.mvp_versions import versions
    metadata, deployment = _rendered(tmp_path, versions()["candidate"], request_logging=True)
    pod = deepcopy(deployment["spec"]["template"])
    env = pod["spec"]["containers"][0]["env"]
    index, = [i for i, row in enumerate(env) if row["name"] == "VLLM_LOGGING_PREFIX"]
    env[index] = {"name": "VLLM_LOGGING_PREFIX"}  # As the API server returns `value: ""`.
    if change == "value-from":
        env[index]["valueFrom"] = {"configMapKeyRef": {"name": "x", "key": "y"}}
    elif change == "other-value":
        env[index]["value"] = "guard"
    elif change == "extra-row":
        env.append({"name": "VLLM_LOGGING_EXTRA"})
    elif change == "missing-row":
        del env[index]

    def check():
        stock._check_pod_spec(pod, "engine", "run-logging", tmp_path / "model", metadata["launch"],
                              cache=metadata["cache_path"], expected_environment=metadata["stock_environment"],
                              chat_template=metadata["chat_template"])
    if change is None:
        check()
    else:
        with pytest.raises(ValueError, match="^MAIN_STOCK_OFFLINE_MODEL_SCOPE_UNVERIFIED$"):
            check()


def test_image_sources_collect_the_output_delivery_member_sources():
    # REQ-12 output delivery member (2026-12-07): output_processor bytes and vllm/outputs.py, once each.
    for path in ("vllm/v1/engine/output_processor.py", "vllm/outputs.py"):
        assert front.IMAGE_SOURCE_PATHS.count(path) == 1
    assert len(set(front.IMAGE_SOURCE_PATHS)) == len(front.IMAGE_SOURCE_PATHS)


# ------------------------------------------------------------------ REQ-08·09 projection products (2026-12-08)


PROJECTION_WINDOW = 128  # EXAMPLE window of the stand-in projection boot (the real one comes from the policy chain).


def _projection_version(tmp_path, monkeypatch, order, seen, qualify, producers=None, *, boot_fails=False,
                        logged_window=PROJECTION_WINDOW):
    """requalify_version on a fake stock with the main boot and the projection boot recorded; `qualify` stands
    in for `requal_projection.qualify_projections`."""
    import requal_projection
    import requal_run
    from guard.collectors import engine_callbacks, lifecycle
    environment = SimpleNamespace(engine=SimpleNamespace(name="vllm", image_digest="EXAMPLE-image"))

    def captured_of(run):
        window = PROJECTION_WINDOW if run.endswith(front.PROJECTION_SIDE_SUFFIX) else 4096
        return {"gpu_devices": ["GPU-1"], "environment": environment, "target_path": tmp_path / (run + "-target.json"),
                "target": {"comparison_config": {"launch": {"max_model_len": window,
                                                            "argv": ["/models", "--max-model-len", str(window)]}},
                           "model_mapping": {"served_model_name": "EXAMPLE-model"}}}

    def read(kubeconfig, *args):
        seen.setdefault("reads", []).append(args)
        return {"items": [{"status": {"phase": "Running", "containerStatuses": [
            {"name": "engine", "restartCount": 2, "state": {"waiting": {"reason": "CrashLoopBackOff"}},
             "lastState": {"terminated": {"reason": "Error", "exitCode": 1}}}]}}]}

    def kube(kubeconfig, *args, **kwargs):
        seen.setdefault("kube", []).append(args)
        return (b"INFO starting\nValueError: EXAMPLE the window is too short for the multi-modal profile\n"
                b"INFO unrelated line\n")

    fake = SimpleNamespace(
        observe=lambda kubeconfig, context, run, *args, **kwargs: (order.append("observe-" + run) or captured_of(run),
                                                                   None, None),
        save=lambda directory, name, value: seen.setdefault("saved", {}).__setitem__(name, value),
        fixed_network_policies=lambda run, serving: {},
        add_network_policy=lambda *args: None,
        verify_network=lambda *args, **kwargs: {},
        diagnostic=lambda error: str(error) if str(error).isupper() else "EXAMPLE_DIAGNOSTIC",
        read=read, kube=kube,
        cleanup_namespaces=lambda kubeconfig, namespaces: {run: "owned_namespace_removed" for run in namespaces})

    def boot(stock_module, kubeconfig, state, namespaces):
        order.append("boot-" + state["run"])
        namespaces.setdefault(state["run"], "uid-" + state["run"])
        if boot_fails and state["run"].endswith(front.PROJECTION_SIDE_SUFFIX):
            raise ValueError("EXAMPLE_ROLLOUT_NOT_READY")

    monkeypatch.setattr(front, "boot", boot)
    monkeypatch.setattr(front, "lifecycle_loaded", lambda state, version: {"codes": []})
    monkeypatch.setattr(front, "overlay_readiness", lambda *args: {"overlay_qualification": None, "lif01_overlay": None,
                                                                    "sup04": None, "reason_codes": []})
    monkeypatch.setattr(front, "overlay_code_declaration", lambda state: {})
    monkeypatch.setattr(front, "image_sources", lambda *args: None)

    def products(stock_module, state, captured_value, projection):
        order.append("products-" + state["run"])
        seen["projection"] = (state, captured_value["target"]["comparison_config"]["launch"]["max_model_len"], projection)
        return {"EXAMPLE": "inputs"}, {"EXAMPLE": "products"}, ["projection:native_input_rejection:EXAMPLE_CODE"]

    monkeypatch.setattr(front, "projection_products", products)
    monkeypatch.setattr(requal_projection, "served", lambda value: 3 if value == {"EXAMPLE": "products"} else 0)
    monkeypatch.setattr(requal_run, "send", lambda *args: order.append("send") or {"sl-before": {"sent": True, "status": 200}})
    monkeypatch.setattr(front, "engine_log_text", lambda stock_module, kubeconfig, state: (
        f"INFO Initializing a V1 LLM engine with config: model='/models', max_seq_len={logged_window}, x=1\n"
        if state["run"].endswith(front.PROJECTION_SIDE_SUFFIX) else "INFO max_seq_len=4096,\n"))
    monkeypatch.setattr(front, "remove_workloads", lambda stock_module, kubeconfig, state: order.append("teardown-" + state["run"]))
    monkeypatch.setattr(front, "release_gpu", lambda *args: order.append("release"))
    records = {"lifecycle": tmp_path / "records-lifecycle", "callbacks": tmp_path / "records-callbacks"}
    for folder in records.values():
        folder.mkdir()
    monkeypatch.setattr(front, "copy_records", lambda state, destination: records)
    monkeypatch.setattr(lifecycle, "load_prepared", lambda path: {})
    monkeypatch.setattr(engine_callbacks, "load_secret", lambda path: b"")
    monkeypatch.setattr(requal_run, "lifecycle_rows", lambda *args: ([], []))
    monkeypatch.setattr(requal_run, "callback_events", lambda *args: [])

    def chain_checks(version, ownership, rows, events, log, outcomes, **kwargs):
        seen.setdefault("chain", []).append((outcomes, kwargs.get("extra_served", 0)))
        return {"codes": [], "passed": True}

    monkeypatch.setattr(requal_run, "chain_checks", chain_checks)
    monkeypatch.setattr(requal_run, "cudagraph_mode", lambda *args: ("NONE", []))
    monkeypatch.setattr(requal_run, "qualify_side",
                        lambda *args, **kwargs: order.append("producers") or dict(producers or {}))
    monkeypatch.setattr(requal_projection, "qualify_projections", qualify)
    common = {"release": {"version": "0.30.0"}, "uid": "u", "metadata": {}, "probe": {"metadata": {"name": "probe"}},
              "chain": {"import_ownership": None}, "lifecycle_prepared": tmp_path / "lifecycle.json",
              "callback_prepared": tmp_path / "callbacks" / "manifest.json"}
    state = {**common, "side": "baseline", "run": "run-1", "folder": tmp_path, "native_input": None}
    projection_state = {**common, "side": "baseline" + front.PROJECTION_SIDE_SUFFIX,
                        "run": "run-1" + front.PROJECTION_SIDE_SUFFIX, "folder": tmp_path / "projection",
                        "native_input": {"manifest": {"image": "EXAMPLE-image"}},
                        "metadata": {"projection_window": {"max_model_len": PROJECTION_WINDOW}}}
    projection = {"pack": "EXAMPLE-pack", "model_root": tmp_path / "model", "runtime": "EXAMPLE-runtime",
                  "window": PROJECTION_WINDOW, "state": projection_state, "error": None}
    seen["projection_argument"] = projection
    (tmp_path / "out").mkdir()
    return front.requalify_version(fake, "kubeconfig", "context", {"GPU-1"}, {}, state, {"run-1": "uid"},
                                   tmp_path / "out", "tag", projection=projection)


def test_requalify_version_runs_the_projection_products_on_a_second_boot_after_the_main_one_is_released(
        tmp_path, monkeypatch):
    order, seen = [], {}

    def qualify(output, products_value, inputs, **kwargs):
        order.append("projections")
        seen["qualify"] = (output, products_value, inputs, kwargs["runtime"], kwargs["chain_ok"], kwargs["image"],
                           kwargs["engine_window"])
        return {"native_input_rejection": {"bundle": "native_input_rejection",
                                           "review_codes": ["QUALIFICATION_PROJECTION_FLAG_UNBACKED:EXAMPLE"]}}

    report = _projection_version(tmp_path, monkeypatch, order, seen, qualify)
    projection = seen["projection_argument"]
    side = "run-1" + front.PROJECTION_SIDE_SUFFIX
    # The main boot sends the fixed cases only and is released (its producer bundles written) before the
    # projection boot starts; the products run on the projection boot, its bundles after its GPU release.
    assert order == ["boot-run-1", "observe-run-1", "send", "teardown-run-1", "release", "producers",
                     "boot-" + side, "observe-" + side, "products-" + side, "teardown-" + side, "release",
                     "projections"]
    assert "products-run-1" not in order
    state, window, argument = seen["projection"]
    assert state is projection["state"] and window == PROJECTION_WINDOW and argument is projection
    # The main boot's selection rows are its fixed cases only; the projection boot counts its product requests.
    (main_outcomes, main_extra), (boot_outcomes, boot_extra) = seen["chain"]
    assert main_outcomes == {"sl-before": {"sent": True, "status": 200}} and main_extra == 0
    assert boot_outcomes == {} and boot_extra == 3 and report["projection_served_requests"] == 3
    output, products_value, inputs, runtime, chain_ok, image, engine_window = seen["qualify"]
    assert output == tmp_path / "out" / "projections" and products_value == {"EXAMPLE": "products"}
    assert inputs == {"EXAMPLE": "inputs"} and runtime == "EXAMPLE-runtime" and chain_ok is True
    assert image == "EXAMPLE-image"
    assert engine_window["engine_max_model_len"] == engine_window["launch_max_model_len"] == PROJECTION_WINDOW
    assert engine_window["launch_argv_max_model_len"] == PROJECTION_WINDOW and engine_window["engine_log_values"] == [128]
    # The engine startup line evidence of this boot (review finding 2026-12-08): the review re-derives the window.
    assert engine_window["projection_run"] == "run-1" + front.PROJECTION_SIDE_SUFFIX
    assert engine_window["engine_log_window_lines"] == [
        f"INFO Initializing a V1 LLM engine with config: model='/models', max_seq_len={PROJECTION_WINDOW}, x=1"]
    assert len(engine_window["engine_log_sha256"]) == 64
    boot_report = report["projection_boot"]
    assert boot_report["engine_window_requested"] == PROJECTION_WINDOW and boot_report["boot_ready"] is True
    assert boot_report["render_window"] == {"max_model_len": PROJECTION_WINDOW}
    assert boot_report["teardown"] == {"workloads_removed": True, "namespace_cleanup": "owned_namespace_removed",
                                       "gpu_idle": True}
    assert seen["saved"]["projection-boot-0.30.0.json"] is boot_report
    assert report["cases_sent"] is True and report["teardown"]["gpu_idle"] is True
    assert "projection:native_input_rejection:EXAMPLE_CODE" in report["reason_codes"]
    assert "projection:native_input_rejection:QUALIFICATION_PROJECTION_FLAG_UNBACKED:EXAMPLE" in report["reason_codes"]
    assert all(code.startswith("projection:") for code in boot_report["reason_codes"])
    assert report["verdict"] == "FAILED"


def test_a_projection_qualify_exception_never_withholds_the_producer_bundles(tmp_path, monkeypatch):
    import requal_run
    order, seen = [], {}

    def qualify(*args, **kwargs):
        order.append("projections")
        raise TypeError("EXAMPLE_NOT_JSON")

    producers = {key: {"bundle": key, "review_codes": []} for key in requal_run.PRODUCER_KEYS}
    report = _projection_version(tmp_path, monkeypatch, order, seen, qualify, producers=producers)
    assert order.index("producers") < order.index("projections")
    assert "projection:REQUALIFY_PROJECTION_QUALIFY_FAILED" in report["reason_codes"]
    assert "REQUALIFY_QUALIFY_FAILED" not in report["reason_codes"] and report["projections"] == {}
    # The same filter `requalify()` applies: every code is a projection one, so every producer stays reviewable.
    version_codes = [code for code in report["reason_codes"]
                     if not code.startswith((*(key + ":" for key in requal_run.PRODUCER_KEYS), "projection:"))]
    assert version_codes == []
    assert report["producers"] == producers


def test_a_projection_boot_that_never_becomes_ready_records_its_readiness_and_keeps_the_producers(
        tmp_path, monkeypatch):
    import requal_run
    order, seen = [], {}

    def qualify(*args, **kwargs):
        order.append("projections")
        return {}

    producers = {key: {"bundle": key, "review_codes": []} for key in requal_run.PRODUCER_KEYS}
    report = _projection_version(tmp_path, monkeypatch, order, seen, qualify, producers=producers, boot_fails=True)
    side = "run-1" + front.PROJECTION_SIDE_SUFFIX
    # Torn down and released like any boot; nothing sent, nothing qualified.
    assert order[-3:] == ["boot-" + side, "teardown-" + side, "release"] and "projections" not in order
    assert "projection:REQUALIFY_PROJECTION_BOOT_FAILED:EXAMPLE_ROLLOUT_NOT_READY" in report["reason_codes"]
    boot_report = report["projection_boot"]
    assert boot_report["boot_ready"] is False and boot_report["products_run"] is False
    diagnostics = boot_report["readiness_diagnostics"]
    # Startup lines matching the readiness pattern only, read before the namespace is removed.
    assert diagnostics["engine_log"] == ["ValueError: EXAMPLE the window is too short for the multi-modal profile"]
    assert diagnostics["containers"] == [{"pod_phase": "Running", "container": "engine", "restarts": 2,
                                          "current": {"state": "waiting", "reason": "CrashLoopBackOff", "exit_code": None},
                                          "last": {"state": "terminated", "reason": "Error", "exit_code": 1}}]
    assert any("--previous" in args for args in seen["kube"])
    assert boot_report["teardown"]["namespace_cleanup"] == "owned_namespace_removed"
    version_codes = [code for code in report["reason_codes"]
                     if not code.startswith((*(key + ":" for key in requal_run.PRODUCER_KEYS), "projection:"))]
    assert version_codes == [] and report["producers"] == producers


def test_a_projection_boot_with_another_engine_window_is_recorded_as_a_boot_failure(tmp_path, monkeypatch):
    order, seen = [], {}

    def qualify(output, products_value, inputs, **kwargs):
        seen["engine_window"] = kwargs["engine_window"]
        return {}

    report = _projection_version(tmp_path, monkeypatch, order, seen, qualify, logged_window=4096)
    assert "projection:REQUALIFY_PROJECTION_ENGINE_WINDOW_MISMATCH" in report["reason_codes"]
    # The facts are still written as they were seen (the review refuses the REQ-09 bundle from them).
    assert seen["engine_window"]["engine_max_model_len"] == 4096
    assert seen["engine_window"]["launch_max_model_len"] == PROJECTION_WINDOW


def test_requalify_version_records_a_missing_projection_window_without_a_second_boot(tmp_path, monkeypatch):
    import requal_run
    order, seen = [], {}
    producers = {key: {"bundle": key, "review_codes": []} for key in requal_run.PRODUCER_KEYS}
    monkeypatch.setattr(front, "projection_version", lambda *args, **kwargs: order.append("projection-boot"))
    original = front.requalify_version

    def without_window(*args, projection=None, **kwargs):
        return original(*args, projection={**projection, "state": None,
                                           "error": "REQUALIFY_PROJECTION_WINDOW_UNAVAILABLE"}, **kwargs)

    monkeypatch.setattr(front, "requalify_version", without_window)
    report = _projection_version(tmp_path, monkeypatch, order, seen, lambda *args, **kwargs: {}, producers=producers)
    assert "projection-boot" not in order and order.count("release") == 1
    assert "projection:REQUALIFY_PROJECTION_WINDOW_UNAVAILABLE" in report["reason_codes"]
    assert report["producers"] == producers and report["projection_boot"] is None


def test_the_projection_render_changes_only_the_engine_window(tmp_path):
    from tools.mvp_versions import versions
    release = versions()["candidate"]
    plain, plain_deployment = _rendered(tmp_path, release, request_logging=True)
    window, deployment = _rendered(tmp_path, release, request_logging=True,
                                   projection_window=PROJECTION_WINDOW)
    argv, approved = window["launch"]["argv"], plain["launch"]["argv"]
    index = approved.index("--max-model-len") + 1
    assert approved[index] == str(stock.APPROVED_MAX_MODEL_LEN) == "4096" and plain["max_model_len"] == 4096
    assert argv[index] == "128" and window["max_model_len"] == PROJECTION_WINDOW
    assert argv[:index] + argv[index + 1:] == approved[:index] + approved[index + 1:]
    assert deployment["spec"]["template"]["spec"]["containers"][0]["args"] == argv
    assert window["projection_window"] == {"schema": stock.PROJECTION_WINDOW_SCHEMA, "approved_max_model_len": 4096,
                                           "max_model_len": PROJECTION_WINDOW}
    assert "projection_window" not in plain and stock.comparison_launch(window)["max_model_len"] == PROJECTION_WINDOW
    assert window["stock_environment"] == plain["stock_environment"]
    for bad in (4096, 5000, 1, "128", True):
        with pytest.raises(ValueError, match="^MAIN_PROJECTION_WINDOW_INVALID$"):
            _rendered(tmp_path, release, projection_window=bad)
    # A launch that does not carry exactly the approved window is never rewritten.
    changed = deepcopy(plain)
    changed["launch"]["argv"] = list(approved) + ["--max-model-len", "4096"]
    other = deepcopy(plain_deployment)
    other["spec"]["template"]["spec"]["containers"][0]["args"] = list(changed["launch"]["argv"])
    with pytest.raises(ValueError, match="^MAIN_PROJECTION_WINDOW_LAUNCH_CHANGED$"):
        stock.projection_window_launch(other, changed, PROJECTION_WINDOW)


def test_only_a_requalify_side_takes_a_projection_window(tmp_path):
    with pytest.raises(ValueError, match="^CAMPAIGN_PROJECTION_WINDOW_REQUALIFY_ONLY$"):
        front.prepare_side(stock, tmp_path, "baseline", {}, tmp_path / "model", projection_window=PROJECTION_WINDOW)
    assert not (tmp_path / "baseline").exists()


def test_projection_products_record_a_failure_and_never_stop_the_cases(tmp_path, monkeypatch):
    import requal_projection

    def refused(*args, **kwargs):
        raise ValueError("REQUALIFY_PROJECTION_CONFIG_CHANGED")

    monkeypatch.setattr(requal_projection, "projection_inputs", refused)
    fake = SimpleNamespace(diagnostic=lambda error: str(error))
    state = {"native_input": {"assets": tmp_path, "manifest": {}}, "folder": tmp_path}
    inputs, products, codes = front.projection_products(fake, state, {"target_path": tmp_path}, {
        "pack": None, "model_root": tmp_path, "runtime": "EXAMPLE"})
    assert inputs is None and products is None
    assert codes == ["projection:REQUALIFY_PROJECTION_INPUTS_UNAVAILABLE", "projection:REQUALIFY_PROJECTION_CONFIG_CHANGED"]
    # Without a native-input part or projection settings nothing runs.
    assert front.projection_products(fake, {"native_input": None}, {}, {"pack": None}) == (None, None, [])
    assert front.projection_products(fake, state, {}, None) == (None, None, [])


def test_requalify_stops_on_another_host_interpreter_before_any_cluster_change(tmp_path, monkeypatch):
    import os
    import requal_projection
    from tools.mvp_versions import versions

    run_root = tmp_path / "runs"
    root = run_root / "requalify-runtime"
    root.mkdir(parents=True)
    monkeypatch.setattr(stock, "RUN_ROOT", run_root)
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.geteuid, fake_os.chown = (lambda: 0), (lambda *args, **kwargs: None)
    monkeypatch.setattr(front, "os", fake_os)
    monkeypatch.setenv("BYUL_SESSION_DEADLINE", "2099-01-01T00:00:00Z")
    monkeypatch.setattr(stock, "preflight", lambda reference: ({}, versions()))
    monkeypatch.setattr(stock, "require_model", lambda *args: {"files": []})
    monkeypatch.setattr(stock, "source_provenance", lambda *args: {})
    touched = []
    monkeypatch.setattr(front, "remove_stale_namespaces", lambda *args: touched.append("stale-namespaces"))
    monkeypatch.setattr(front, "release_gpu", lambda *args: touched.append("gpu") or ("context", {"GPU-1"}))
    monkeypatch.setattr(front, "prepare_side", lambda *args, **kwargs: touched.append("prepare"))
    monkeypatch.setattr(requal_projection, "host_runtime", lambda: "cpython-3.12.99")
    args = SimpleNamespace(root=root, kubeconfig=tmp_path / "kubeconfig", reference=tmp_path / "reference.json",
                           model_root=tmp_path / "model", requalify=True, preboot=False)
    assert front.requalify(args) is False
    result = json.loads((root / "requalify" / "requalify.json").read_bytes())
    assert result["phase"] == "host-runtime" and result["host_runtime"] == "cpython-3.12.99"
    assert "REQUALIFY_HOST_RUNTIME_MISMATCH" in result["reason_codes"] and not touched
