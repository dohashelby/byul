"""Campaign supply window front-step parts that need no cluster (2026-12-04 user decision)."""
from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
import struct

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
    assert front.SUPPLY_WINDOW_CHECKS == ("SUP-05", "SUP-09", "SUP-10", "SUP-11", "SUP-12")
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
    # Every window check's two role Pods of a side are scheduled together on one g6.2xlarge
    # (8 vCPU, 32 GiB) next to the node's own daemons: requests stay within 6 CPU and 24 GiB.
    requests = window.ROLE_RESOURCES["requests"]
    pods = len(window.WINDOW_CHECKS) * len(window.ROLES)
    assert requests["cpu"].endswith("m") and requests["memory"].endswith("Gi")
    assert pods * int(requests["cpu"][:-1]) <= 6000 and pods * int(requests["memory"][:-2]) <= 24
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
    assert len(names) == 20 and all(len(name) <= 63 for name in names)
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
    checks = ["SUP-05", "SUP-09", "SUP-10", "SUP-11", "SUP-12"]
    sides = window.side_declarations(tmp_path / "published", producers, checks)
    config = campaign.build(pack, envs, [*checks, "PLT-01"],
                            {side: tmp_path / f"{side}-target.json" for side in front.SIDES},
                            sides=sides, supply_window={"checks": checks})
    assert supply_window_settings(config)["checks"] == set(checks)
    assert {"SUP-09", "SUP-10", "SUP-11", "SUP-12"}.isdisjoint(config["check_config"])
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
