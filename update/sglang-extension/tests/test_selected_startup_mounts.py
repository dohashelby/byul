"""Selected SGLang launch and protected mount contracts, without live transport."""

from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang import obs02_parser_boot, obs02_parser_launch
from guard_sglang.native_b import episode_executor
from guard_sglang.native_b.live import ASSET_SCHEMA
from guard_sglang.native_b.supply import prepare_supply_session
from guard_sglang.native_b.termination import prepare_termination_session
from guard_sglang.native_c.sglang_combined_preparation import candidate_session
from guard_sglang.sup04_source_launch import prepare_source_launch, source_launch_mount_profile
from guard_sglang.supply_pod import _read_source_mount

from test_native_b_startup_inputs import ARGS, prepare


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("case", ["normal_start", "configuration_parse_rejection"])
def test_selected_parser_boot_seals_correct_assets(monkeypatch, version, case):
    prepared = prepare(version)
    monkeypatch.setattr(obs02_parser_launch, "prepare_selected_startup", lambda *a, **k: prepared)
    original, _, combined = candidate_session(version, include_initialization=True)
    termination = prepare_termination_session(version)[2] if case == "normal_start" else None
    provider = get_provider("sglang")
    assets, receipt, arguments = provider.evidence_contract(
        "sglang_owned_obs02_parser_launch", None, None, None, None, combined=combined, termination=termination,
        case=case, normal_arguments=ARGS, normal_launch={}, attempt_id="ATTEMPT-EXAMPLE")
    assert assets["combined-bootstrap.py"] != original["combined-bootstrap.py"]
    assert b"return agent.run_selected" in assets["combined-bootstrap.py"]
    assert (b"_TERMINATION_SENSOR = None" in assets["combined-bootstrap.py"]) == bool(termination)
    assert all(sha256_hex(raw) == receipt["asset_sha256"][name] for name, raw in assets.items())
    assert sha256_hex(canonical_json(arguments)) == prepared[
        "normal_arguments_sha256" if termination else "configuration_rejection_arguments_sha256"]
    assert ARGS[-1].encode() not in canonical_json(receipt) and not receipt["installed"]
    factory = provider.executor("observation_state", episode_executor.IMPLEMENTATION, version)
    assert factory is episode_executor.configuration_episode_factory
    assert Path(episode_executor.__file__) in provider.execution_recipe_files(factory)


def test_rejection_parser_return_cannot_enter_engine_launch(monkeypatch, tmp_path):
    launcher_calls = []
    monkeypatch.setattr(obs02_parser_boot.runpy, "run_module", lambda *a, **k: launcher_calls.append(a))
    monkeypatch.setattr(obs02_parser_boot, "_journal", lambda p: (tmp_path / "original").open("wb"))
    monkeypatch.setattr(obs02_parser_boot, "import_module", lambda name: SimpleNamespace(
        prepare_server_args=lambda arguments: None))
    class Probe:
        def __init__(self, config, **callbacks):
            self.on_record = callbacks["on_record"]

        def shared_delegate(self, loader):
            return object()

        def close(self):
            self.on_record(b"fixture journal")

    class Finder:
        def __init__(self, bases):
            self.bases = bases

    finder = Finder([])
    monkeypatch.setattr(sys, "meta_path", [finder])
    modules = {"obs02-parser-probe.py": SimpleNamespace(ParserSupportProbe=Probe, SERVER="fixture.parser",
                _argv_hash=lambda argv: "example"), "obs02-parser-process.py": object(),
               "obs02-parser-loader.py": SimpleNamespace(code_digest=None)}
    profiler = SimpleNamespace(verified_bytes=None, _private_module=lambda name, filename, raw: modules[filename])
    config = {"case": "configuration_parse_rejection", "expected_arguments_sha256": "example", "sources": {}}
    with pytest.raises(RuntimeError, match="REJECTION_UNEXPECTED_RETURN"):
        obs02_parser_boot.run_selected([], config=config, directory="unused", finder=finder, finder_type=Finder,
            profiler=profiler, sources={name: b"" for name in modules})
    assert not launcher_calls and sys.meta_path == [finder]
    assert (tmp_path / "original").read_bytes() == b"fixture journal"


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_sup04_selected_mounted_reader_preserves_exact_metadata(version):
    combined = candidate_session(version, include_model_selection=True)[2]
    supply = prepare_supply_session(version, "supconsumption")[2]
    assets, _ = prepare_source_launch(combined, supply)
    recipe = source_launch_mount_profile(combined, supply)
    names = ("combined-bootstrap.py", "combined-launch.py", "sitecustomize.py", "guard_source_provenance.py",
             "guard_supply_sensor.py", "guard_model_selection_sensor.py")
    assets_in_pod = {name: {"bytes": len(assets[name]), "sha256": sha256_hex(assets[name]), "mount_readonly": True}
                     for name in names}
    packet = {"schema": ASSET_SCHEMA, "assets": assets_in_pod, "mountinfo_sha256": "e"*64,
              "producer_authenticated": False}
    def read(source, stdin, timeout_ms, stdout_limit):
        return {"exit_code": 0, "stdout_complete": True, "cleanup_complete": True,
                "source_sha256": sha256_hex(source), "stdin_sha256": sha256_hex(stdin),
                "binding_before_sha256": "a"*64, "binding_after_sha256": "a"*64, "stdout": canonical_json(packet)}
    readers = SimpleNamespace(_read_exact=read)
    assert _read_source_mount(readers, recipe) == packet
    assets_in_pod["guard_source_provenance.py"]["mount_readonly"] = False
    with pytest.raises(ValueError, match="SOURCE_MOUNT_CHANGED"):
        _read_source_mount(readers, recipe)
