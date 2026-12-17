"""SUP-03·SUP-04 before-main role step parts that need no cluster (2026-12-04 decision "남은 PASS 경로 세 갈래를 연다")."""
from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
import os

import pytest

from guard.adapters import vllm_supply_read_callback as observer
from guard.executors import supply_scope_rules as rules
import supply_template_probe as probe
import supply_window as window


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _mark(run_dir, name, value="ATTEMPT-EXAMPLE1"):
    (run_dir / name).write_text(value + "\n")


def test_role_probe_records_its_own_reads_against_the_role_list(tmp_path, monkeypatch):
    root = tmp_path / "models"
    root.mkdir()
    (root / "config.json").write_text('{"EXAMPLE": true}')
    (root / "generation_config.json").write_text('{"EXAMPLE": "generation"}')
    monkeypatch.setattr(probe, "ROOT", str(root))
    copy = probe.copy_inventory()
    approved = {"model/" + name: digest for name, digest in copy.items()}

    hooks = []  # The role process installs a permanent audit hook; the test process emulates its open event.

    def read_config():
        path = str(root / "config.json")
        hooks[-1]("open", (path, "r", 0))
        with open(path, encoding="utf-8") as stream:
            stream.read()

    def broken():
        raise ModuleNotFoundError("EXAMPLE")

    request = {"session": "ab" * 16, "role": "normal", "target_sha256": "1" * 64, "producer_sha256": "2" * 64,
               "approved": approved, "removed": None}
    record = probe.run(request, observer_module=observer, steps=[("config", read_config)], watch=False, settle=0,
                       install_hook=hooks.append)
    assert record["schema"] == rules.ROLE_RECORD_SCHEMA and record["role"] == "normal"
    assert record["probe_source_sha256"] == sha256(Path(probe.__file__).read_bytes()).hexdigest()
    assert {"phase": "OPEN", "root": 0, "relative": "config.json", "write": False, "regular": True,
            "size": len('{"EXAMPLE": true}')} in record["rows"]
    assert record["loaders"] == [{"name": "config", "exit": 0}]
    assert record["hashes"] == approved and record["copy"] == copy
    # No inotify watch here: the record says so, and guard keeps the challenge incomplete.
    assert record["completeness"]["watched"] is False
    rules.validate_role_record(record, role="normal", target_sha256="1" * 64, producer_sha256="2" * 64)
    failed = probe.run(request, observer_module=observer, steps=[("broken", broken)], watch=False, settle=0,
                       install_hook=hooks.append)
    assert failed["loaders"] == [{"name": "broken", "exit": 1, "error": "ModuleNotFoundError"}]


def test_role_probe_refuses_a_malformed_request(tmp_path):
    path = tmp_path / "request.json"
    path.write_text(json.dumps({"role": "attacker"}))
    with pytest.raises(ValueError, match="SUP03_ROLE_REQUEST_INVALID"):
        probe.wait_request(str(path), timeout=1)


def test_challenge_removes_one_approved_file_the_normal_role_read():
    rows = [{"phase": "OPEN", "root": 0, "relative": name, "regular": True, "write": False}
            for name in ("config.json", "generation_config.json")]
    rows.append({"phase": "INOTIFY", "root": 0, "relative": "tokenizer.json", "regular": True, "write": False})
    approved = {"model/config.json": "a" * 64, "model/generation_config.json": "b" * 64, "model/tokenizer.json": "c" * 64}
    assert window.choose_removed({"rows": rows}, approved) == "model/generation_config.json"
    assert window.choose_removed({"rows": rows[:1]}, approved) == "model/config.json"
    with pytest.raises(ValueError, match="SUP03_ROLE_NO_ATTRIBUTED_READ"):
        window.choose_removed({"rows": rows[2:]}, approved)  # inotify-only reads are not attributed


def test_copies_hold_only_small_regular_model_files_and_never_the_weights(tmp_path, monkeypatch):
    model = tmp_path / "model"
    model.mkdir()
    (model / "config.json").write_text("{}")
    (model / "weights.safetensors").write_bytes(b"x")
    (model / "link.json").symlink_to(model / "config.json")
    monkeypatch.setattr(window, "COPY_LIMIT", 1)  # Anything above one byte stands in for a weight shard.
    (model / "weights.safetensors").write_bytes(b"xx")
    copies = window.prepare_copies(tmp_path / "root", model, ["SUP-03", "SUP-04"])
    for side in ("baseline", "candidate"):
        normal = Path(copies[side]["SUP-03"]["normal"])
        assert sorted(path.name for path in normal.iterdir()) == []  # "{}" is two bytes > limit
        assert Path(copies[side]["SUP-04"]["challenge"]).is_dir()
        assert not list(Path(copies[side]["SUP-04"]["challenge"]).iterdir())
    monkeypatch.setattr(window, "COPY_LIMIT", 64)
    copies = window.prepare_copies(tmp_path / "root2", model, ["SUP-03"])
    normal = Path(copies["baseline"]["SUP-03"]["normal"])
    assert sorted(path.name for path in normal.iterdir()) == ["config.json", "weights.safetensors"]
    assert not (normal / "link.json").exists()
    assert oct((normal / "config.json").stat().st_mode & 0o777) == "0o444"
    assert set(copies["baseline"]) == {"SUP-03"}


def test_role_pods_have_no_gpu_and_their_own_command(tmp_path):
    for check_id, command in (("SUP-03", ["python3", "-B", "/guard-tools/supply_template_probe.py"]),
                              ("SUP-04", ["python3", "-B", "-c", window.SUP04_ROLE_PROGRAM])):
        dirs = [tmp_path / name for name in ("work", "assets", "journals")]
        pod = window.before_role_pod("run-x", "img@sha256:" + "a" * 64, tmp_path / "copy", *dirs, check_id)
        container, = pod["spec"]["containers"]
        assert container["command"] == command
        assert "runtimeClassName" not in pod["spec"]
        assert not any("nvidia.com/gpu" in part for part in container["resources"].values())
        # Booted beside the still-running main engine: its own small request, not the after-window one.
        assert container["resources"] == window.BEFORE_ROLE_RESOURCES
        assert window.pod_need(pod) == (100, 2 << 30)
        model, = [row for row in pod["spec"]["volumes"] if row["name"] == "model"]
        assert model["hostPath"]["path"] == str(tmp_path / "copy")  # never the main model root
        assert {"name": "model", "mountPath": "/models", "readOnly": True} in container["volumeMounts"]


def test_role_paths_and_declarations_of_the_before_main_checks(tmp_path):
    paths = window.role_paths(tmp_path, "baseline", "SUP-03")
    assert paths["normal"]["prepared"].endswith("/SUP-03/normal/role-record.json")
    assert window.role_paths(tmp_path, "candidate", "SUP-04")["challenge"]["prepared"].endswith(
        "/SUP-04/challenge/role-declaration.json")
    states = {side: {"callback_prepared": tmp_path / side / "engine-callbacks" / "manifest.json"}
              for side in ("baseline", "candidate")}
    extras = window.before_extras(states, ["SUP-03", "SUP-04", "SUP-05"])
    assert extras["baseline"] == {"SUP-03": {"callback_prepared": str(states["baseline"]["callback_prepared"])},
                                  "SUP-04": {"node_image_verification": "local-containerd-v1"}}
    producers = {side: tmp_path / side / "producer.pyz" for side in ("baseline", "candidate")}
    sides = window.side_declarations(tmp_path, producers, ["SUP-03", "SUP-05"], extras=extras)
    assert set(sides["baseline"]["check_config"]["SUP-03"]) == {"normal", "challenge", "callback_prepared"}
    assert set(sides["baseline"]["check_config"]["SUP-05"]) == {"normal", "challenge"}
    from guard.configuration import supply_window_roles
    raw = {"check_config": sides["baseline"]["check_config"], "run_binding": sides["baseline"]["run_binding"]}
    assert set(supply_window_roles(raw, "SUP-03")) == {"normal", "challenge"}


def test_before_phase_announcement_has_its_own_file(tmp_path):
    published = {}
    window.write_announcement(tmp_path, "baseline", {"schema": window.ANNOUNCEMENT_SCHEMA}, lambda p, d: published.update({p: d}),
                              phase="before")
    window.write_announcement(tmp_path, "baseline", {"schema": window.ANNOUNCEMENT_SCHEMA}, lambda p, d: published.update({p: d}))
    assert sorted(Path(path).name for path in published) == ["baseline-supply-window-before.json",
                                                             "baseline-supply-window.json"]


def test_before_step_opens_after_main_ready_and_closes_after_the_before_dispatch(tmp_path):
    clock, calls = _Clock(), []

    def sleep(seconds):
        clock.sleep(seconds)
        if clock.now >= 2 and not (tmp_path / "baseline-main-ready.txt").exists():
            _mark(tmp_path, "baseline-main-ready.txt")
        if "open" in calls and clock.now >= 30:
            _mark(tmp_path, "baseline-before-dispatched.txt")

    def open_window(attempt):
        calls.append("open")
        assert attempt == "ATTEMPT-EXAMPLE1"
        return {"announced": True, "roles": {"SUP-03-normal": {"published": True}}}

    def close_window(state):
        calls.append("close")
        assert (tmp_path / "baseline-before-dispatched.txt").exists()
        return {"namespaces": {}}

    report = window.before_step(tmp_path, "baseline", guard_alive=lambda: True, open_window=open_window,
                                close_window=close_window, deadline=1000, clock=clock, sleep=sleep, poll=1)
    assert calls == ["open", "close"] and report["phase"] == "before" and report["evidence"] is False
    assert report["announced"] and report["guard_window_dispatched"] and report["closed"]


@pytest.mark.parametrize("marker", ["baseline-main-dispatched.txt", "baseline-dispatched.txt"])
def test_before_step_boots_nothing_when_guard_skipped_the_phase(tmp_path, marker):
    _mark(tmp_path, marker)
    report = window.before_step(tmp_path, "baseline", guard_alive=lambda: True,
                                open_window=lambda attempt: pytest.fail("no role Pod"),
                                close_window=lambda state: pytest.fail("nothing to close"),
                                deadline=10, clock=_Clock(), sleep=lambda s: None, poll=1)
    assert report["skipped"] == "SIDE_DISPATCHED_WITHOUT_BEFORE_WINDOW" and not report["opened"]


def test_probe_sources_ship_the_unmodified_observer():
    sources = window.probe_sources()
    assert sources["vllm_supply_read_callback.py"] == Path(observer.__file__).read_bytes()
    assert sources["supply_template_probe.py"] == Path(probe.__file__).read_bytes()
    assert os.path.basename(probe.RECORD) == "role-record.json"
