"""Verify streaming and official evidence retention with a local fixture process."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest

from guard.models import Mode, canonical_json, load_pack, sha256_hex
from guard.core.select import select
from guard.store import Store
from guard_sglang import obs02_armed_collection
from guard_sglang.observer_replay import SavedObserverExecutor
from test_native_b_armed_exit import final_frame
from tests.builders import environment, policy


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("fresh", [True, False])
def test_armed_gate_archives_first_line_before_control_and_replays_exact_original(tmp_path, monkeypatch, version, fresh):
    config, receipt, envelope, _ = final_frame(version, ended=True)
    env = environment(engine={"name": "sglang", "version": version})
    attempt = "ATTEMPT-B39-EXAMPLE"
    target, observer = {"lab": True}, {"namespace": "fixture", "pod": "observer", "container": "reader"}
    binding = {"context": "fixture"}
    scope = {"environment_sha256": env.ref().sha256, "target_sha256": sha256_hex(canonical_json(target)),
             "binding_sha256": sha256_hex(canonical_json(binding)), "attempt_sha256": sha256_hex(attempt.encode())}
    config["watch"].update(scope)
    armed = json.loads(envelope["arm_raw"])
    armed.update(scope, input_sha256=sha256_hex(canonical_json(config)))
    first = canonical_json(armed) + b"\n"
    packet = {**envelope["packet"], "input_sha256": armed["input_sha256"], "arm_sha256": sha256_hex(first)}
    final = canonical_json(packet) + b"\n"
    directory, marker = tmp_path / "capture", tmp_path / "approved-callback"
    observed = []
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    args = {"observation_state_required_components": ["engine"], "profiler_backend_kind": "none",
            "profiler_required_ranks": []}
    pair = [env if v == version else environment(id="ENV-OTHER", engine={"name": "sglang", "version": v})
            for v in ("0.5.22", "0.5.23")]
    selected = policy(pack.ref(), scope={"include": ["OBS-02"]}, values={"OBS-02": args})
    plan = select(pack, pair, selected, mode=Mode.update)
    store = Store(tmp_path / "store")
    store.put_many([*pair, selected, plan])

    class Transport:
        binary = "fixture-kubectl"

        def __init__(self, other_target, other_env, *, duration, runner):
            assert (other_target, other_env) == (target, env)
            self.binding = binding
            self.target_sha256 = scope["target_sha256"]

        def _verify(self, *, require_ready):
            assert require_ready is False

    def current(*args):
        actor, reader = deepcopy(armed["actor_after_pidfd"]), deepcopy(armed["observer"])
        for row in (actor, reader):
            row.update(observed_started_ns=80, observed_finished_ns=90)
        observed.append("fresh")
        return {"actor_now": actor, "observer_now": reader, "checked_at_ns": 100 if fresh else armed["expires_ns"]}

    def spawn(argv, **options):
        assert argv[:2] == ["fixture-kubectl", "--context=fixture"] and "-i" in argv
        code = ("import hashlib,sys,time\nfrom pathlib import Path\n"
                "assert hashlib.sha256(sys.stdin.buffer.read()).hexdigest()==sys.argv[1]\n"
                f"sys.stdout.buffer.write({first!r});sys.stdout.buffer.flush()\n"
                "until=time.monotonic()+1\n"
                "while not Path(sys.argv[2]).exists() and time.monotonic()<until:time.sleep(0.01)\n"
                f"sys.stdout.buffer.write({final!r});sys.stdout.buffer.flush()\n")
        return subprocess.Popen([sys.executable, "-u", "-c", code, armed["input_sha256"], str(marker)], **options)

    def control():
        assert (directory / "arm-original.jsonl").read_bytes() == first
        observed.append("approved")
        marker.touch(exist_ok=False)

    monkeypatch.setattr(obs02_armed_collection, "KubernetesHTTP", Transport)
    monkeypatch.setattr(obs02_armed_collection, "verify_surviving_observer", lambda current_transport, pod: None)
    monkeypatch.setattr(obs02_armed_collection, "_inspect", current)
    result = obs02_armed_collection.collect_armed_exit(
        store, plan.ref(), env, target, observer, config, receipt, attempt_id=attempt, directory=directory,
        approved_control=control, popen=spawn,
    )
    assert observed == (["fresh", "approved"] if fresh else ["fresh"])
    assert marker.exists() is fresh
    assert result["control_status"] == ("OBS02_APPROVED_CONTROL_INVOKED" if fresh else "OBS02_ARM_PRECONDITION_UNVERIFIED")
    assert result["capture_complete"] and not result["whole_scope_complete"]
    assert Path(result["original_path"]).read_bytes() == first + final
    if fresh:
        with pytest.raises(FileExistsError, match="CONTROL_ALREADY_CLAIMED"):
            obs02_armed_collection.collect_armed_exit(
                store, plan.ref(), env, target, observer, config, receipt, attempt_id=attempt,
                directory=tmp_path / "second-directory", approved_control=control, popen=spawn,
            )
    inputs = {"receipt": "termination-receipt.json", "envelope": "armed-envelope.json",
              "armed_watch": "armed-input.json", "armed_stdout": "termination-reader-original.jsonl"}
    cfg = {k: scope[k] for k in ("target_sha256", "binding_sha256", "attempt_sha256")}
    for key, name in inputs.items():
        path = directory / name
        cfg.update({key: str(path), key + "_sha256": sha256_hex(path.read_bytes())})
    check = pack.checks["OBS-02"]
    report = SavedObserverExecutor("observation_state", cfg).run(check, env, {}, None, tmp_path / "report")
    scope_result = report.observations["activation_scope_complete"]
    assert scope_result.value is False and scope_result.collected
    original = next(item for item in report.artifacts if item.name == "termination-reader-original.jsonl")
    assert original.path.read_bytes() == first + final
    path = directory / inputs["armed_stdout"]
    path.write_bytes(b" " + path.read_bytes())
    with pytest.raises(ValueError, match="ARCHIVE_ORIGINAL_CHANGED"):
        SavedObserverExecutor("observation_state", cfg).prepare(check, env, {})
