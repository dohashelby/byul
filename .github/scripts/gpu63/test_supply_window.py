"""Campaign supply window front-step parts that need no cluster (2026-12-04 user decision)."""
from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
import struct
from types import SimpleNamespace

import pytest

import campaign_update as front
import supply_substitution_probe as substitution
import supply_window as window


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _attempt(run_dir, name, value="ATTEMPT-EXAMPLE1"):
    (run_dir / name).write_text(value + "\n")


def test_window_opens_after_main_dispatch_and_closes_only_after_guard_window_dispatch(tmp_path):
    clock, calls = _Clock(), []

    def sleep(seconds):
        clock.sleep(seconds)
        if clock.now >= 2 and not (tmp_path / "baseline-main-dispatched.txt").exists():
            _attempt(tmp_path, "baseline-main-dispatched.txt")
        if "open" in calls and clock.now >= 40:
            _attempt(tmp_path, "baseline-dispatched.txt")

    def open_window(attempt_id):
        calls.append("open")
        assert attempt_id == "ATTEMPT-EXAMPLE1"
        clock.now += 30
        return {"announced": True, "roles": {"SUP-05-normal": {"published": True}}}

    def close_window(state):
        calls.append("close")
        assert (tmp_path / "baseline-dispatched.txt").exists()
        return {"namespaces": {}}

    report = window.window_step(tmp_path, "baseline", guard_alive=lambda: True, open_window=open_window,
                                close_window=close_window, deadline=1000, clock=clock, sleep=sleep)
    assert calls == ["open", "close"]
    assert report["opened"] and report["announced"] and report["guard_window_dispatched"] and report["closed"]
    assert report["evidence"] is False and report["seconds"]["open"] == 30
    assert report["estimated_node_cost_usd"] == round(report["seconds"]["window_total"] / 3600 * window.NODE_HOURLY_USD, 4)


def test_a_side_dispatched_without_window_boots_nothing(tmp_path):
    _attempt(tmp_path, "candidate-dispatched.txt")
    touched = []
    report = window.window_step(tmp_path, "candidate", guard_alive=lambda: True, open_window=touched.append,
                                close_window=touched.append, deadline=1000, clock=_Clock(), sleep=lambda s: None)
    assert touched == [] and report["skipped"] == "SIDE_DISPATCHED_WITHOUT_WINDOW"


def test_guard_ending_first_never_opens_and_a_failed_open_still_closes(tmp_path):
    clock = _Clock()
    touched = []
    report = window.window_step(tmp_path, "baseline", guard_alive=lambda: False, open_window=touched.append,
                                close_window=touched.append, deadline=1000, clock=clock, sleep=clock.sleep)
    assert touched == [] and report["stopped_before_marker"]
    _attempt(tmp_path, "baseline-main-dispatched.txt")
    closed = []

    def broken(attempt_id):
        raise RuntimeError("EXAMPLE boot failure")

    with pytest.raises(RuntimeError):
        window.window_step(tmp_path, "baseline", guard_alive=lambda: True, open_window=broken,
                           close_window=closed.append, deadline=1000, clock=clock, sleep=clock.sleep)
    assert closed == [None]


def test_a_forged_marker_is_refused_before_any_boot(tmp_path):
    _attempt(tmp_path, "baseline-main-dispatched.txt", "not-an-attempt")
    closed = []
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_ATTEMPT_MARKER_INVALID"):
        window.window_step(tmp_path, "baseline", guard_alive=lambda: True, open_window=lambda a: pytest.fail("booted"),
                           close_window=closed.append, deadline=1000, clock=_Clock(), sleep=lambda s: None)
    assert closed == [None]


def _published_roles(tmp_path, side):
    roles = window.role_paths(tmp_path / "published", side, "SUP-05")
    for role, files in roles.items():
        for name, path in files.items():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(json.dumps({"EXAMPLE": [side, role, name]}))
    return roles


def test_announcement_is_what_guard_pins_and_the_notice_is_what_guard_aborts_on(tmp_path):
    from guard import application
    roles = _published_roles(tmp_path, "baseline")
    producer = tmp_path / "producer.pyz"
    producer.write_bytes(b"# EXAMPLE producer")
    side_raw = {"run_binding": {"SUP-05": {"record_producer": str(producer)}}}
    written = {}
    window.write_announcement(tmp_path, "baseline", window.announcement("baseline", "ATTEMPT-X", {"SUP-05": roles}),
                              lambda path, data: written.setdefault(path, data))
    raw = written[tmp_path / "baseline-supply-window.json"]
    _, pins = application._verify_supply_window(raw, "baseline", "ATTEMPT-X", {"SUP-05": roles}, side_raw)
    assert pins["SUP-05"]["normal"] == sha256(Path(roles["normal"]["prepared"]).read_bytes()).hexdigest()
    assert pins["SUP-05"]["record_producer"] == sha256(producer.read_bytes()).hexdigest()
    notice = json.dumps(window.unavailable("baseline", "ATTEMPT-X", "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED")).encode()
    with pytest.raises(application._SupplyWindowUnavailable, match="SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"):
        application._verify_supply_window(notice, "baseline", "ATTEMPT-X", {"SUP-05": roles}, side_raw)
    with pytest.raises(ValueError, match="^SUPPLY_WINDOW_INPUT_CHANGED$"):
        application._verify_supply_window(raw, "candidate", "ATTEMPT-X", {"SUP-05": roles}, side_raw)


def test_campaign_assembly_turns_the_window_on_for_sup05_with_distinct_side_files(tmp_path):
    from guard.configuration import for_side, requested_input_paths, supply_window_roles, supply_window_settings
    from guard.models import load_pack
    from tests.builders import environment
    import stock_capture as stock
    pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    producers = {side: tmp_path / side / "producer.pyz" for side in front.SIDES}
    sides = window.merge_sides({"baseline": {"run_binding": {"OBS-11": {"record_session": "ab" * 16}}}},
                               window.side_declarations(tmp_path / "published", producers, ["SUP-05"]))
    assert sides["baseline"]["run_binding"]["OBS-11"] == {"record_session": "ab" * 16}
    assert front.SUPPLY_WINDOW_CHECKS == ("SUP-03", "SUP-04", "LIF-01", "SUP-07", "SUP-05", "SUP-09", "SUP-10", "SUP-11",
                                          "SUP-12")
    from tools import campaign_config as campaign
    config = campaign.build(pack, envs, ["SUP-05", "PLT-01"],
                            {side: tmp_path / f"{side}-target.json" for side in front.SIDES},
                            sides=sides, supply_window={"checks": ["SUP-05"]})
    assert supply_window_settings(config)["checks"] == {"SUP-05"}
    files = [{path for role in supply_window_roles(for_side(config, side), "SUP-05").values() for path in role.values()}
             for side in front.SIDES]
    assert not files[0] & files[1]
    deferred = {str(path) for _, path, late in requested_input_paths(config) if late == "owned-supply-window/1"}
    assert deferred == files[0] | files[1]
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_DECLARATION_CONFLICT"):
        window.merge_sides({"baseline": {"run_binding": {"SUP-05": {"record_producer": "/a"}}}},
                           {"baseline": {"run_binding": {"SUP-05": {"record_producer": "/b"}}}})


def _safetensors(path, data=b"\x01" * 8192):
    header = json.dumps({"w": {"dtype": "U8", "shape": [len(data)], "data_offsets": [0, len(data)]}}).encode()
    path.write_bytes(struct.pack("<Q", len(header)) + header + data)
    return 8 + len(header)


def test_challenge_replacement_changes_tensor_bytes_only(tmp_path):
    shard = tmp_path / "model-00001-of-00001.safetensors"
    start = _safetensors(shard)
    original = shard.read_bytes()
    change = substitution.replace_tensor_bytes(shard, 4096)
    after = shard.read_bytes()
    assert len(after) == len(original) and after[:start] == original[:start]
    assert after[start:start + 4096] == bytes(b ^ 0xFF for b in original[start:start + 4096])
    assert after[start + 4096:] == original[start + 4096:]
    assert change["offset"] == start and change["sha256_before"] == sha256(original).hexdigest()
    assert change["sha256_after"] == sha256(after).hexdigest() != change["sha256_before"]
    tiny = tmp_path / "tiny.safetensors"
    _safetensors(tiny, b"\x01" * 16)
    with pytest.raises(ValueError, match="SAFETENSORS_DATA_REGION_TOO_SMALL"):
        substitution.replace_tensor_bytes(tiny, 4096)


def test_role_pods_carry_no_gpu_and_fit_together_on_the_node():
    import supply_lab
    pod = window.role_pod(supply_lab.engine_pod("run-baseline-wn", "img@sha256:" + "a" * 64, Path("/approved"),
                                                Path("/w/case-work"), Path("/w/assets"), Path("/w/journals"),
                                                physical_gpu=False))
    container, = pod["spec"]["containers"]
    assert "runtimeClassName" not in pod["spec"]
    assert container["resources"] == window.ROLE_RESOURCES
    # Every GPU-less window check's two role Pods of a side and the window GPU Pod are scheduled together
    # on one g6.2xlarge (8 vCPU, 32 GiB): allocatable is 6 CPU after the kubelet reservations, and the
    # kube-system Pods already request 0.86 of it (pair run 0.32→0.33: 0.86 + 0.5 + 10 x 0.5 = 6.36 left
    # no room for the side's tenth role Pod).
    pods = [window.ROLE_RESOURCES["requests"]] * (
        len(set(window.WINDOW_CHECKS) - set(window.GPU_WINDOW_CHECKS)) * len(window.ROLES))
    pods.append(window.GPU_RESOURCES["requests"])
    assert all(row["cpu"].endswith("m") and row["memory"].endswith("Gi") for row in pods)
    cpu = window.SYSTEM_REQUEST_CPU_M + sum(window.cpu_millis(row["cpu"]) for row in pods)
    assert cpu <= window.NODE_ALLOCATABLE_CPU_M and sum(int(row["memory"][:-2]) for row in pods) <= 24
    assert {"name": "NVIDIA_VISIBLE_DEVICES", "value": "void"} in container["env"]
    assert container["command"][-1] == "--serve"
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_ROLE_POD_GPU_ASSIGNED"):
        window.role_pod(supply_lab.engine_pod("run", "img", Path("/approved"), Path("/w/case-work"),
                                              Path("/w/assets"), Path("/w/journals")))


def test_sup09_roles_have_their_own_pods_folders_and_default_lifecycle_manifest(tmp_path):
    import stock_capture as stock
    from guard.collectors.lifecycle import load_prepared
    names = {window.role_namespace("campaign-20261204T000000Z", side, cid, role)
             for side in front.SIDES for cid in window.WINDOW_CHECKS for role in window.ROLES}
    names |= {window.gpu_namespace("campaign-20261204T000000Z", side) for side in front.SIDES}
    assert len(names) == 30 and all(len(name) <= 63 for name in names)
    assert window.role_base(tmp_path, "baseline", "SUP-05", "normal") != window.role_base(
        tmp_path, "baseline", "SUP-09", "normal")
    paths = window.role_paths(tmp_path / "published", "baseline", "SUP-09")
    assert all(Path(paths[role]["prepared"]).parent.name == "lifecycle" for role in window.ROLES)
    sup10 = window.role_paths(tmp_path / "published", "baseline", "SUP-10")
    assert all(Path(sup10[role]["prepared"]).parent.name == "lifecycle" for role in window.ROLES)
    assert {sup10[role]["prepared"] for role in window.ROLES}.isdisjoint({paths[role]["prepared"] for role in window.ROLES})
    sup11 = window.role_paths(tmp_path / "published", "baseline", "SUP-11")
    assert all(Path(sup11[role]["prepared"]).parent.name == "lifecycle" for role in window.ROLES)
    sup12 = window.role_paths(tmp_path / "published", "baseline", "SUP-12")
    assert all(Path(sup12[role]["prepared"]).parent.name == "lifecycle" for role in window.ROLES)
    assert len({role_files[role]["prepared"] for role_files in (paths, sup10, sup11, sup12) for role in window.ROLES}) == 8
    assert window.role_base(tmp_path, "baseline", "SUP-12", "normal") != window.role_base(
        tmp_path, "baseline", "SUP-05", "normal")
    assert window.role_namespace("campaign-20261204T000000Z", "candidate", "SUP-12", "challenge") \
        == "campaign-20261204T000000Z-candidate-wsup12c"
    assert window.role_base(tmp_path, "baseline", "SUP-11", "challenge") != window.role_base(
        tmp_path, "baseline", "SUP-09", "challenge")
    assert Path(window.role_paths(tmp_path / "published", "baseline", "SUP-05")["normal"]["prepared"]).parent.name \
        == "native17"
    info = window._lifecycle_assets(stock, paths["normal"]["prepared"])
    assert info["manifest_path"] == paths["normal"]["prepared"]
    manifest = load_prepared(info["manifest_path"], expected_sha256=info["manifest_sha256"])
    assert manifest["session"] == info["session"]


def test_campaign_assembly_defers_and_pins_both_window_checks(tmp_path):
    from guard import application
    from guard.configuration import for_side, requested_input_paths, supply_window_roles, supply_window_settings
    from guard.models import load_pack
    from tests.builders import environment
    import stock_capture as stock
    from tools import campaign_config as campaign
    pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    producers = {side: tmp_path / side / "producer.pyz" for side in front.SIDES}
    checks = ["LIF-01", "SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11", "SUP-12"]
    sides = window.side_declarations(tmp_path / "published", producers, checks)
    config = campaign.build(pack, envs, [*checks, "PLT-01"],
                            {side: tmp_path / f"{side}-target.json" for side in front.SIDES},
                            sides=sides, supply_window={"checks": checks})
    assert supply_window_settings(config)["checks"] == set(checks)
    assert {"LIF-01", "SUP-07", "SUP-09", "SUP-10", "SUP-11", "SUP-12"}.isdisjoint(config["check_config"])
    deferred = {str(path) for _, path, late in requested_input_paths(config) if late == "owned-supply-window/1"}
    roles = {cid: supply_window_roles(for_side(config, "baseline"), cid) for cid in checks}
    assert {path for cid in checks for role in roles[cid].values() for path in role.values()} <= deferred
    for cid in checks:
        for files in roles[cid].values():
            for path in files.values():
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                Path(path).write_text(json.dumps({"EXAMPLE": path}))
    producers["baseline"].parent.mkdir(parents=True, exist_ok=True)
    producers["baseline"].write_bytes(b"# EXAMPLE producer")
    written = {}
    window.write_announcement(tmp_path, "baseline", window.announcement("baseline", "ATTEMPT-X", roles),
                              lambda path, data: written.setdefault(path, data))
    _, pins = application._verify_supply_window(written[tmp_path / "baseline-supply-window.json"], "baseline",
                                                "ATTEMPT-X", roles, for_side(config, "baseline"))
    assert set(pins) == set(checks)
    assert pins["SUP-09"]["challenge"] == sha256(Path(roles["SUP-09"]["challenge"]["prepared"]).read_bytes()).hexdigest()
    assert pins["SUP-10"]["normal_target"] == sha256(Path(roles["SUP-10"]["normal"]["target"]).read_bytes()).hexdigest()
    assert pins["SUP-11"]["challenge_target"] == sha256(
        Path(roles["SUP-11"]["challenge"]["target"]).read_bytes()).hexdigest()
    assert pins["SUP-11"]["record_producer"] == pins["SUP-09"]["record_producer"]
    # SUP-12 drops its normal-only reader entry and is pinned like the others.
    assert pins["SUP-12"]["normal"] == sha256(Path(roles["SUP-12"]["normal"]["prepared"]).read_bytes()).hexdigest()
    assert pins["SUP-12"]["challenge_target"] == sha256(
        Path(roles["SUP-12"]["challenge"]["target"]).read_bytes()).hexdigest()
    assert pins["SUP-12"]["record_producer"] == pins["SUP-05"]["record_producer"]


# --- Window GPU Pod (LIF-01, SUP-07) -------------------------------------------------------

def test_window_gpu_pod_holds_one_gpu_with_role_sized_requests():
    import supply_lab
    pod = window.gpu_pod(supply_lab.engine_pod("run-baseline-wgpu", "img@sha256:" + "a" * 64, Path("/approved"),
                                               Path("/w/case-work"), Path("/w/assets"), Path("/w/journals")))
    container, = pod["spec"]["containers"]
    assert pod["spec"]["runtimeClassName"] == "nvidia" and container["resources"] == window.GPU_RESOURCES
    assert container["resources"]["requests"]["nvidia.com/gpu"] == container["resources"]["limits"]["nvidia.com/gpu"] == "1"
    assert {"name": "NVIDIA_VISIBLE_DEVICES", "value": "void"} not in container["env"]
    assert {"name": "HF_HUB_OFFLINE", "value": "1"} in container["env"] and container["command"][-1] == "--serve"
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_GPU_POD_UNASSIGNED"):
        window.gpu_pod(supply_lab.engine_pod("run", "img", Path("/approved"), Path("/w/case-work"), Path("/w/assets"),
                                             Path("/w/journals"), physical_gpu=False))
    assert window.GPU_WINDOW_CHECKS == ("LIF-01", "SUP-07")
    assert window.WINDOW_CHECKS[:2] == window.GPU_WINDOW_CHECKS  # Produced before any GPU-less role Pod exists.


def test_guard_waits_at_the_product_maximum_once_a_gpu_check_is_in_the_window():
    from guard.configuration import SUPPLY_WINDOW_DEFAULT_WAIT_SECONDS, SUPPLY_WINDOW_MAX_WAIT_SECONDS
    assert window.guard_wait_seconds(["SUP-05", "SUP-12"]) == SUPPLY_WINDOW_DEFAULT_WAIT_SECONDS
    assert window.guard_wait_seconds(list(window.WINDOW_CHECKS)) == SUPPLY_WINDOW_MAX_WAIT_SECONDS
    estimate = window.estimate(window.WINDOW_CHECKS)
    assert estimate["gpu_seconds"] == window.ESTIMATED_SECONDS["LIF-01"] + window.ESTIMATED_SECONDS["SUP-07"]
    assert estimate["node_cost_usd"] == round(estimate["seconds"] / 3600 * window.NODE_HOURLY_USD, 4)
    assert window.GPU_WINDOW_SECONDS < SUPPLY_WINDOW_MAX_WAIT_SECONDS


class _Stock:
    def __init__(self):
        self.cleaned = []

    @staticmethod
    def diagnostic(error):
        import re
        value = str(error)
        return value if re.fullmatch(r"[A-Z][A-Z0-9_]{0,117}", value) else "MAIN_CAPTURE_UNAVAILABLE"

    def cleanup_namespaces(self, kubeconfig, namespaces):
        self.cleaned.append(list(namespaces))
        return {run: "owned_namespace_removed" for run in namespaces}


def _gpu_world(tmp_path, monkeypatch, *, record=None, boot=None, clock=None):
    import supply_lab
    checks = list(window.GPU_WINDOW_CHECKS)
    win = {"checks": checks, "sources": {}, "digest": {"baseline": "d" * 64},
           "policy": {"LIF-01": {"supply_total_budget_ms": 1800000}, "SUP-07": {}},
           "roles": {"baseline": {cid: window.role_paths(tmp_path / "published", "baseline", cid) for cid in checks}}}
    requests, published, namespaces = [], {}, {}

    def host_dirs(base):
        dirs = tuple(base / name for name in ("case-work", "native-assets", "native-journals", "case-control"))
        for path in dirs:
            path.mkdir(parents=True)
        return dirs

    def role_pod(stock, kubeconfig, run, image, model_root, dirs, sources, owned, *, physical_gpu=False):
        assert physical_gpu is True
        if boot is not None:
            raise boot
        owned[run] = "uid-" + run
        return owned[run]

    lab = {"target": {"lab": True, "environment_ref": {"id": "EXAMPLE"}}, "raw": b'{"EXAMPLE":"gpu target"}',
           "sha256": "e" * 64, "binding": {"pod_uid": "pod-1"}, "owner": {"EXAMPLE": True}}

    def role_record(stock, kubeconfig, run, side, check_id, role, env, window_, reference, lab_, *rest, timeout):
        requests.append((check_id, role, window_["policy"][check_id], timeout))
        if record is not None:
            record(check_id, role)
        prepared = Path(window_["roles"][side][check_id][role]["prepared"])
        prepared.parent.mkdir(parents=True, exist_ok=True)
        prepared.write_text(json.dumps({"EXAMPLE": [check_id, role]}))
        return {"published": True, "record_sha256": "f" * 64}

    monkeypatch.setattr(window, "_host_dirs", host_dirs)
    monkeypatch.setattr(window, "_role_pod", role_pod)
    monkeypatch.setattr(window, "_lab_target", lambda *args: lab)
    monkeypatch.setattr(window, "_gpu_binding", lambda *args: {"gpu_model": "NVIDIA L4"})
    monkeypatch.setattr(window, "_role_record", role_record)
    monkeypatch.setattr(supply_lab, "snapshot", lambda *args, **kwargs: (lab["binding"], lab["owner"]))
    stock = _Stock()

    def publish(path, data):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)
        published[str(path)] = data

    def run(**kwargs):
        return window.open_gpu(stock, "kubeconfig", "context", tmp_path / "campaign-x", "baseline",
                               SimpleNamespace(), {"image": "img"}, win, checks, model_root=Path("/m"),
                               reference=Path("/r"), namespaces=namespaces, publish=publish,
                               devices={"GPU-1"}, **({"clock": clock} if clock else {}), **kwargs)

    return win, run, requests, published, namespaces, stock


def test_one_gpu_pod_produces_four_sessions_in_order_and_one_target_for_every_gpu_role(tmp_path, monkeypatch):
    win, run, requests, published, namespaces, stock = _gpu_world(tmp_path, monkeypatch)
    state = run()
    assert state["unavailable"] == {} and state["run"] == "campaign-x-baseline-wgpu"
    assert [(cid, role) for cid, role, _, _ in requests] == [("LIF-01", "normal"), ("LIF-01", "challenge"),
                                                             ("SUP-07", "normal"), ("SUP-07", "challenge")]
    # The side's enterprise policy values of the check, not an empty policy.
    assert requests[0][2] == {"supply_total_budget_ms": 1800000} and requests[2][2] == {}
    targets = [win["roles"]["baseline"][cid][role]["target"] for cid in window.GPU_WINDOW_CHECKS for role in window.ROLES]
    assert set(published) == set(targets) and len(set(published.values())) == 1
    assert "campaign-x-baseline-wgpu" in namespaces and stock.cleaned == []  # Kept for guard's reads.
    assert state["estimated_node_cost_usd"] == round(state["seconds"]["total"] / 3600 * window.NODE_HOURLY_USD, 4)


def test_a_gpu_check_without_its_records_is_unavailable_alone(tmp_path, monkeypatch):
    def record(check_id, role):
        if (check_id, role) == ("SUP-07", "normal"):
            raise ValueError("SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED")

    win, run, requests, published, namespaces, stock = _gpu_world(tmp_path, monkeypatch, record=record)
    state = run()
    assert state["unavailable"] == {"SUP-07": "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"}
    assert ("SUP-07", "challenge") not in [(cid, role) for cid, role, _, _ in requests]
    assert set(published) == {win["roles"]["baseline"]["LIF-01"][role]["target"] for role in window.ROLES}
    assert stock.cleaned == [] and "campaign-x-baseline-wgpu" in namespaces


def test_a_busy_producer_or_a_failed_gpu_pod_leaves_no_gpu_namespace(tmp_path, monkeypatch):
    def record(check_id, role):
        raise TimeoutError("POD_ROLE_TIME_BUDGET")

    _, run, requests, published, namespaces, stock = _gpu_world(tmp_path, monkeypatch, record=record)
    state = run()
    assert state["unavailable"] == {"LIF-01": "POD_ROLE_TIME_BUDGET", "SUP-07": "SUPPLY_WINDOW_GPU_PRODUCER_BUSY"}
    assert len(requests) == 1 and published == {}
    assert stock.cleaned == [["campaign-x-baseline-wgpu"]] and namespaces == {}
    _, run, requests, published, namespaces, stock = _gpu_world(
        tmp_path / "boot", monkeypatch, boot=ValueError("ADMITTED_POD_GPU_ASSIGNMENT_CHANGED"))
    state = run()
    assert state["unavailable"] == dict.fromkeys(window.GPU_WINDOW_CHECKS, "ADMITTED_POD_GPU_ASSIGNMENT_CHANGED")
    assert requests == [] and published == {}


def test_the_gpu_time_budget_stops_further_gpu_roles(tmp_path, monkeypatch):
    clock = _Clock()

    def record(check_id, role):
        clock.now += 700

    _, run, requests, published, _, _ = _gpu_world(tmp_path, monkeypatch, record=record, clock=clock)
    state = run(budget=1500)
    assert [(cid, role) for cid, role, _, _ in requests] == [("LIF-01", "normal"), ("LIF-01", "challenge"),
                                                             ("SUP-07", "normal")]
    assert requests[2][3] == 100  # The receipt wait never outlasts the GPU budget.
    assert state["unavailable"] == {"SUP-07": "SUPPLY_WINDOW_GPU_TIME_BUDGET"}
    assert len(published) == 2


def test_open_side_announces_gpu_checks_first_and_guard_pins_only_the_prepared_ones(tmp_path, monkeypatch):
    from guard import application

    def record(check_id, role):
        if check_id == "SUP-07":
            raise ValueError("SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED")

    win, _, requests, _, namespaces, stock = _gpu_world(tmp_path, monkeypatch, record=record)
    win["checks"] = ["LIF-01", "SUP-07", "SUP-12"]
    win["roles"]["baseline"]["SUP-12"] = window.role_paths(tmp_path / "published", "baseline", "SUP-12")
    order = []

    def open_role(stock_, kubeconfig, context, root, side, check_id, role, *rest, track=None):
        order.append((check_id, role))
        for name, path in win["roles"][side][check_id][role].items():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(json.dumps({"EXAMPLE": [check_id, role, name]}))
        return {"published": True}

    monkeypatch.setattr(window, "open_role", open_role)
    written = {}

    def publish(path, data):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)
        written[path] = data

    state = window.open_side(stock, "kubeconfig", "context", tmp_path / "campaign-x", "baseline", SimpleNamespace(),
                             {"image": "img"}, win, tmp_path, "ATTEMPT-X", model_root=Path("/m"), reference=Path("/r"),
                             namespaces=namespaces, publish=publish, devices={"GPU-1"})
    assert state["announced"] and state["unavailable_checks"] == {"SUP-07": "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"}
    assert [cid for cid, _, _, _ in requests][:2] == ["LIF-01", "LIF-01"] and order == [("SUP-12", "normal"),
                                                                                       ("SUP-12", "challenge")]
    assert state["estimate"] == window.estimate(win["checks"])
    raw = written[tmp_path / "baseline-supply-window.json"]
    document = json.loads(raw)
    assert set(document["checks"]) == {"LIF-01", "SUP-12"}
    assert document["diagnostics"] == {"unavailable_checks": {"SUP-07": "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"}}
    producer = tmp_path / "producer.pyz"
    producer.write_bytes(b"# EXAMPLE producer")
    side_raw = {"run_binding": {cid: {"record_producer": str(producer)} for cid in win["checks"]}}
    _, pins = application._verify_supply_window(raw, "baseline", "ATTEMPT-X", win["roles"]["baseline"], side_raw)
    assert set(pins) == {"LIF-01", "SUP-12"}
    lif01 = win["roles"]["baseline"]["LIF-01"]
    assert pins["LIF-01"]["normal_target"] == pins["LIF-01"]["challenge_target"] == sha256(
        Path(lif01["normal"]["target"]).read_bytes()).hexdigest()


def test_close_side_removes_the_gpu_namespace_first(tmp_path):
    stock = _Stock()
    root = tmp_path / "campaign-x"
    cases = window.gpu_base(root, "baseline") / "case-work" / "cases" / window_cache_name()
    cases.mkdir(parents=True)
    namespaces = {"campaign-x-baseline-wsup12c": "u1", "campaign-x-baseline-wgpu": "u2", "campaign-x-baseline-wsup12n": "u3"}
    state = {"root": root, "side": "baseline", "checks": ["LIF-01", "SUP-07", "SUP-12"], "roles": {},
             "namespaces": sorted(namespaces), "gpu": {"run": "campaign-x-baseline-wgpu"}}
    out = window.close_side(stock, "kubeconfig", state, namespaces)
    assert stock.cleaned[0][0] == "campaign-x-baseline-wgpu" and namespaces == {}
    assert set(out["namespaces"].values()) == {"owned_namespace_removed"}
    assert not (window.gpu_base(root, "baseline") / "case-work" / "cases").exists()


def window_cache_name():
    import supply_cache_probe
    return supply_cache_probe.CACHE_NAME


class _FailingStock(_Stock):
    """A stock whose reads answer like kubectl for a Pending role Pod (diagnostic inputs only)."""

    def read(self, kubeconfig, *args):
        if args[-1] == "events":
            return {"items": [{"type": "Warning", "reason": "FailedScheduling", "count": 3,
                               "lastTimestamp": "2026-12-06T14:40:00Z", "involvedObject": {"name": "engine"},
                               "message": "EXAMPLE 0/1 nodes are available: 1 Insufficient memory."}]}
        return {"status": {"phase": "Pending", "conditions": [
            {"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "EXAMPLE"}]}}

    def kube(self, kubeconfig, *args, **kwargs):
        return b"EXAMPLE log line\n"


def _side_world(tmp_path, monkeypatch, checks, fail):
    """open_side over GPU-less checks only; `fail(check_id, role, track)` may raise for one role."""
    win = {"checks": list(checks), "sources": {}, "digest": {"baseline": "d" * 64}, "policy": {},
           "roles": {"baseline": {cid: window.role_paths(tmp_path / "published", "baseline", cid) for cid in checks}}}
    namespaces, order = {}, []

    def open_role(stock_, kubeconfig, context, root, side, check_id, role, *rest, track=None):
        order.append((check_id, role))
        run = window.role_namespace(root.name, side, check_id, role)
        track.update(run=run, stage="namespace")
        namespaces[run] = "uid-" + run
        fail(check_id, role, track)
        for name, path in win["roles"][side][check_id][role].items():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(json.dumps({"EXAMPLE": [check_id, role, name]}))
        return {"published": True}

    monkeypatch.setattr(window, "open_role", open_role)
    written = {}

    def publish(path, data):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)
        written[Path(path).name] = data

    stock = _FailingStock()
    state = window.open_side(stock, "kubeconfig", "context", tmp_path / "campaign-x", "baseline", SimpleNamespace(),
                             {"image": "img"}, win, tmp_path, "ATTEMPT-X", model_root=Path("/m"), reference=Path("/r"),
                             namespaces=namespaces, publish=publish)
    return win, state, order, written, namespaces


def test_one_failed_gpu_less_role_aborts_only_its_own_check(tmp_path, monkeypatch):
    """Pair run 0.32→0.33: SUP-12 normal unpublished took the side's other window checks down with it."""
    from guard import application

    def fail(check_id, role, track):
        if (check_id, role) == ("SUP-12", "normal"):
            track["stage"] = "producer"
            raise ValueError("SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED")

    win, state, order, written, namespaces = _side_world(tmp_path, monkeypatch, ["SUP-09", "SUP-12", "SUP-10"], fail)
    assert order == [("SUP-09", "normal"), ("SUP-09", "challenge"), ("SUP-12", "normal"),
                     ("SUP-10", "normal"), ("SUP-10", "challenge")]  # no SUP-12 challenge after its normal failed
    assert state["announced"] and "unavailable" not in state
    assert state["unavailable_checks"] == {"SUP-12": "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"}
    failed = state["roles"]["SUP-12-normal"]
    assert failed["published"] is False and failed["stage"] == "producer" and failed["error_type"] == "ValueError"
    assert failed["diagnostic"] == "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED" and failed["frames"]
    assert failed["pod"]["phase"] == "Pending" and failed["pod"]["events"][0]["reason"] == "FailedScheduling"
    assert "campaign-x-baseline-wsup12n" in state["namespaces"]  # still closed with the side
    document = json.loads(written["baseline-supply-window.json"])
    assert set(document["checks"]) == {"SUP-09", "SUP-10"}
    assert document["diagnostics"] == {"unavailable_checks": {"SUP-12": "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"}}
    producer = tmp_path / "producer.pyz"
    producer.write_bytes(b"# EXAMPLE producer")
    side_raw = {"run_binding": {cid: {"record_producer": str(producer)} for cid in win["checks"]}}
    _, pins = application._verify_supply_window(written["baseline-supply-window.json"], "baseline", "ATTEMPT-X",
                                                win["roles"]["baseline"], side_raw)
    assert set(pins) == {"SUP-09", "SUP-10"}


def test_the_side_is_unavailable_only_when_no_window_check_is_left(tmp_path, monkeypatch):
    def fail(check_id, role, track):
        raise ValueError("SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED")

    _, state, order, written, _ = _side_world(tmp_path, monkeypatch, ["SUP-09", "SUP-12"], fail)
    assert order == [("SUP-09", "normal"), ("SUP-12", "normal")]
    assert not state["announced"] and state["unavailable"] == "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"
    assert json.loads(written["baseline-supply-window.json"])["diagnostics"] == {
        "unavailable": "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"}


def test_failure_details_keep_the_command_facts_and_free_text_out_of_the_code(tmp_path):
    error = ValueError("MAIN_OWNED_PROCESS_UNAVAILABLE")
    error.facts = {"argv": ["kubectl", "--kubeconfig", "<kubeconfig>", "-n", "run", "wait"], "returncode": 1,
                   "timed_out": False, "capture_complete": True, "stdout_over_limit": False,
                   "stderr_tail": "EXAMPLE error: timed out waiting for the condition on pods/engine"}
    out = window.failure_details(_FailingStock(), "kubeconfig", "run", error, {"run": "uid"}, {"stage": "pod_ready"})
    assert out["stage"] == "pod_ready" and out["process"] == error.facts and "error_message" not in out
    assert out["pod"]["log_tail"] == "EXAMPLE log line\n"
    free = window.failure_details(_Stock(), "kubeconfig", None, KeyError("EXAMPLE uid"), {})
    assert free["diagnostic"] == "MAIN_CAPTURE_UNAVAILABLE" and free["error_type"] == "KeyError"
    assert free["error_message"] == "'EXAMPLE uid'" and "pod" not in free and "stage" not in free


def test_an_unpublished_role_keeps_its_producer_facts_in_the_failure(monkeypatch):
    # 2026-12-09 0.33 SUP-07 challenge: the receipt was unpublished but the report lost the producer exit.
    def role_into(out, *args, **kwargs):
        out.update(seconds_producer=12.5, probe_exit=3, receipt_published=False, stdout_bytes=0, stderr_bytes=4096)
        raise ValueError("SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED")

    monkeypatch.setattr(window, "_role_record_into", role_into)
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED") as caught:
        window._role_record("stock", "kubeconfig", "run", "candidate", "SUP-07", "challenge")
    facts = {"seconds_producer": 12.5, "probe_exit": 3, "receipt_published": False, "stdout_bytes": 0,
             "stderr_bytes": 4096}
    assert caught.value.role_facts == facts
    out = window.failure_details(_Stock(), "kubeconfig", None, caught.value, {})
    assert out["diagnostic"] == "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED" and out["role_facts"] == facts
    assert "role_facts" not in window.failure_details(_Stock(), "kubeconfig", None, ValueError("EXAMPLE"), {})


def test_window_step_and_before_step_report_the_check_codes(tmp_path):
    state = {"announced": True, "roles": {}, "unavailable_checks": {"SUP-03": "MAIN_OWNED_PROCESS_UNAVAILABLE"}}
    for step, marker in ((window.before_step, "baseline-main-ready.txt"), (window.window_step, "baseline-main-dispatched.txt")):
        _attempt(tmp_path, marker)
        done = "baseline-before-dispatched.txt" if step is window.before_step else "baseline-dispatched.txt"
        (tmp_path / done).write_text("x\n")
        report = step(tmp_path, "baseline", guard_alive=lambda: True, open_window=lambda attempt: state,
                      close_window=lambda value: {}, deadline=10, clock=_Clock(), sleep=lambda s: None, poll=1)
        assert report["unavailable_checks"] == {"SUP-03": "MAIN_OWNED_PROCESS_UNAVAILABLE"}


def test_a_failed_command_keeps_its_facts_and_its_code(monkeypatch):
    import stock_capture

    def capture(argv, **kwargs):
        return {"returncode": 1, "stdout_bytes": b"", "stderr_bytes": b"EXAMPLE " * 100 + b"tail",
                "capture": {"timed_out": False, "complete": True}}

    monkeypatch.setattr(stock_capture, "capture_pipes", capture)
    with pytest.raises(ValueError) as caught:
        stock_capture.kube("/secret/kubeconfig", "-n", "run", "wait", "pod/engine", timeout=30)
    error = caught.value
    assert type(error) is ValueError and str(error) == "MAIN_OWNED_PROCESS_UNAVAILABLE"
    assert stock_capture.diagnostic(error) == "MAIN_OWNED_PROCESS_UNAVAILABLE"
    assert error.facts["argv"][:3] == ["kubectl", "--kubeconfig", "<kubeconfig>"] and "wait" in error.facts["argv"]
    assert error.facts["returncode"] == 1 and error.facts["stderr_tail"].endswith("tail")
    assert len(error.facts["stderr_tail"]) == 600 and "/secret/kubeconfig" not in json.dumps(error.facts)


def test_resource_quantities_read_like_kubernetes():
    assert [window.cpu_millis(v) for v in ("500m", "4", "0.5", "", None, "1.0001")] == [500, 4000, 500, 0, 0, 1001]
    assert window.memory_bytes("2Gi") == 2 << 30 and window.memory_bytes("128Mi") == 128 << 20
    assert window.memory_bytes("26376344Ki") == 26376344 * 1024 and window.memory_bytes("1G") == 10 ** 9
    assert window.memory_bytes("1024") == 1024 and window.memory_bytes("") == 0


class _NodeStock(_Stock):
    """kubectl answers for one node and its unfinished Pods (the jsonpath lines `node_room` asks for)."""

    def __init__(self, lines, *, allocatable=None, nodes=1):
        super().__init__()
        self.lines, self.nodes, self.created = lines, nodes, []
        self.allocatable = allocatable or {"cpu": "6", "memory": "26376344Ki"}

    def read(self, kubeconfig, *args):
        assert args == ("get", "nodes")
        return {"items": [{"metadata": {"name": "node-a"}, "status": {"allocatable": self.allocatable}}] * self.nodes}

    def kube(self, kubeconfig, *args, **kwargs):
        assert args[:3] == ("get", "pods", "-A") and args[-1].startswith("jsonpath=")
        return "".join(line + "\n" for line in self.lines).encode()


def _row(pod, cpu, memory="128Mi", *, node="node-a", deleting="", init="", overhead=","):
    return "\t".join((pod, node, deleting, f"{cpu},{memory};", init, overhead))


def _before_pod_doc(tmp_path, check_id="SUP-03"):
    dirs = [tmp_path / name for name in ("work", "assets", "journals")]
    return window.before_role_pod("run-x", "img@sha256:" + "a" * 64, tmp_path / "copy", *dirs, check_id)


# What the node held when the pair run 0.32→0.33 opened its before window (main engine and campaign Pods up).
_MAIN_SIDE = [_row("kube-system/kube-apiserver", "250m", ""), _row("kube-system/kube-controller-manager", "200m", ""),
              _row("kube-system/kube-scheduler", "100m", ""), _row("kube-system/etcd", "100m", "100Mi"),
              _row("kube-system/coredns-1", "100m", "70Mi"), _row("kube-system/coredns-2", "100m", "70Mi"),
              _row("kube-system/tetragon-operator", "10m", "64Mi"), _row("kube-system/cilium", "", ""),
              _row("run/serving-engine", "4", "12Gi"), _row("run/engine-test-probe", "100m", "256Mi"),
              _row("run/gateway", "100m", "128Mi"), _row("run/external-test-probe", "50m", "64Mi")]


def test_node_fit_stops_a_before_role_pod_the_node_cannot_schedule(tmp_path):
    pod = _before_pod_doc(tmp_path)
    # The earlier shape: record Pods requesting their 200m limit, a 500m role request -> 6.03 CPU > 6.
    old = window.role_pod(_before_pod_doc(tmp_path), {"requests": {"cpu": "500m", "memory": "2Gi"},
                                                      "limits": {"cpu": "4", "memory": "20Gi"}})
    stock = _NodeStock(_MAIN_SIDE + [_row("run/record-collector", "200m"), _row("run/record-sink", "200m")]
                       + [_row("run/gateway-relay-part", "20m", "32Mi")])
    track = {}
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_NODE_CPU_INSUFFICIENT"):
        window.node_fit(stock, "kubeconfig", old, track)
    room = track["node"]
    assert room["allocatable_cpu_m"] == 6000 and room["requested_cpu_m"] == 5530 and room["need_cpu_m"] == 500
    assert next(iter(room["largest_cpu_m"])) == "run/serving-engine"
    failed = window.failure_details(stock, "kubeconfig", None, ValueError("SUPPLY_WINDOW_NODE_CPU_INSUFFICIENT"), {},
                                    {"stage": "node_fit", **track})
    assert failed["stage"] == "node_fit" and failed["node"]["requested_cpu_m"] == 5530
    # Now: explicit 20m record requests and the 100m before request; all four before Pods fit.
    lines = _MAIN_SIDE + [_row("run/record-collector", "20m"), _row("run/record-sink", "20m"),
                          _row("run/gateway-relay-part", "20m", "32Mi")]
    for index in range(len(window.BEFORE_MAIN_CHECKS) * len(window.ROLES)):
        room = window.node_fit(_NodeStock(lines), "kubeconfig", pod)
        assert room["need_cpu_m"] == 100 and room["need_memory_bytes"] == 2 << 30
        lines = lines + [_row(f"before-{index}/engine", "100m", "2Gi")]
    assert window.node_fit(_NodeStock(lines), "kubeconfig", pod)["requested_cpu_m"] == 5570


def test_node_fit_leaves_the_decision_to_the_wait_when_it_cannot_tell(tmp_path):
    pod = _before_pod_doc(tmp_path, "SUP-04")
    full = [_row("run/serving-engine", "5950m")]
    # Room held by a terminating Pod is not counted against the new Pod: the scheduler gets it back.
    room = window.node_fit(_NodeStock([_row("old/engine", "5950m", deleting="2026-12-06T14:40:00Z")]),
                           "kubeconfig", pod)
    assert room["terminating_cpu_m"] == 5950
    # Pending Pods hold nothing on the node; they are named for the diagnostic.
    room = window.node_fit(_NodeStock([_row("other/engine", "4", node="")]), "kubeconfig", pod)
    assert room["requested_cpu_m"] == 0 and room["unscheduled"] == ["other/engine"]
    # Not one node, or an unreadable answer: a snapshot without a decision.
    assert "requested_cpu_m" not in window.node_fit(_NodeStock(full, nodes=2), "kubeconfig", pod)
    track = {}
    window.node_fit(_NodeStock(["not a pod line"]), "kubeconfig", pod, track)
    assert track["node"] == {"unavailable": "SUPPLY_WINDOW_NODE_REQUESTS_UNREADABLE"}
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_NODE_CPU_INSUFFICIENT"):
        window.node_fit(_NodeStock(full), "kubeconfig", pod)
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_NODE_MEMORY_INSUFFICIENT"):
        window.node_fit(_NodeStock([_row("run/serving-engine", "1", "25Gi")]), "kubeconfig", pod)
    # Init containers count by the largest one, the overhead on top (as the scheduler sums them).
    room = window.node_fit(_NodeStock([_row("run/a", "100m", init="1,1Gi;300m,1Gi;", overhead="50m,1Mi")]),
                           "kubeconfig", pod)
    assert room["requested_cpu_m"] == 1050


# ---------------------------------------------------------------------------
# Engine choice from data (2026-12-15 user decision: SGLang SUP-07·SUP-12 window).

def test_an_unpublished_role_names_the_probe_cause_or_the_window_code():
    assert window.unpublished_code({"published": False}) == window.UNPUBLISHED == "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"
    assert window.unpublished_code({"published": False, "gap_code": "SUP07_EXAMPLE_NO_CACHE"}) == "SUP07_EXAMPLE_NO_CACHE"
    for code in ("free text", "", 3, None, "x" * 200, "A" * 119):
        assert window.unpublished_code({"published": False, "gap_code": code}) == window.UNPUBLISHED
    assert window.unpublished_code(None) == window.UNPUBLISHED


def test_engine_profiles_are_data_and_name_only_after_main_window_checks():
    profiles = window.engine_profiles()
    assert profiles["schema"] == window.ENGINE_PROFILES_SCHEMA
    assert profiles["default_engine"] in profiles["engines"]
    for engine in profiles["engines"]:
        checks = window.engine_profile_checks(engine)
        assert checks and checks <= set(window.WINDOW_CHECKS)
        assert not checks & set(window.BEFORE_MAIN_CHECKS)
    # An engine without a profile row has no window probe.
    assert window.engine_profile_checks("EXAMPLE-unknown") == frozenset()
    # Every implemented window check has a vLLM and an SGLang probe row (2026-12-15 SUP-07·SUP-12, 2026-12-17 the rest).
    assert window.engine_profile_checks("vllm") == window.engine_profile_checks("sglang") == set(window.WINDOW_CHECKS)


def test_prepare_bundles_the_pair_engine_into_both_producers(tmp_path):
    import zipfile
    reference = tmp_path / "reference.json"
    reference.write_text("{}")
    prepared = window.prepare(tmp_path / "published", tmp_path / "producer", reference, ["SUP-12"], engine="vllm")
    assert prepared["engine"] == "vllm" and prepared["checks"] == ["SUP-12"]
    for side in front.SIDES:
        with zipfile.ZipFile(prepared["producers"][side]) as bundle:
            assert json.loads(bundle.read("supply-engine.json"))["engine"] == "vllm"
    assert json.loads(prepared["sources"]["supply-engine.json"])["engine"] == "vllm"
    with pytest.raises(ValueError, match="^SUPPLY_ENGINE_PROFILE_UNAVAILABLE$"):
        window.prepare(tmp_path / "published", tmp_path / "other", reference, ["SUP-12"], engine="EXAMPLE-unknown")
