"""Retain the exact independent originals and the derived OBS-02 archive."""

from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import sha256_hex
from guard_sglang import obs02_rejection_originals
from guard_sglang.native_b.parser_evidence import replay_configuration_episode_files
from guard_sglang.native_b.stderr_pipe import replay_stderr_pipe_files
from test_native_b_stderr_pipe import frame
from tests.builders import environment


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_selected_rejection_retains_pipe_originals_and_guard_episode(version, tmp_path, monkeypatch):
    prep, cli, config, pipe, exit_bundle = frame(tmp_path, monkeypatch, version)
    cli["actor_after"] = None
    monkeypatch.setattr(obs02_rejection_originals, "prepare_selected_startup", lambda *a, **k: prep)
    saved = {}
    def fixture_boundary(public, private, directory):
        saved[Path(directory).name] = {**public, **private}
    monkeypatch.setattr(obs02_rejection_originals, "write_assets_bundle", fixture_boundary)
    env = environment(engine={"name": "sglang", "version": version})
    result = get_provider("sglang").evidence_contract("sglang_owned_obs02_selected_rejection_originals",
        None, env.ref(), env, {}, normal_arguments=[], normal_launch={}, attempt_id="ATTEMPT-EXAMPLE",
        cli_envelope=cli, stderr_config=config, stderr_envelope=pipe, exit_bundle=exit_bundle,
        directory=tmp_path / "archive")
    assert result["version"] == version and not result["whole_check_verified"]
    assert sha256_hex(saved["manifest"]["selected-rejection-originals.json"]) == result["manifest_sha256"]
    original = replay_stderr_pipe_files(saved["pipe-originals"], receipt_sha256=result["original_pipe_receipt_sha256"])
    episode = replay_configuration_episode_files(saved["episode"],
        receipt_sha256=result["derived_episode_receipt_sha256"])
    assert original["details_complete"] and original["independent_exit"]["pidfd_exit_interval_observed"]
    assert original["error_original"]["raw"] == saved["episode"]["protected-stderr-original.bin"]
    assert episode["review"]["facts"]["error_correspondence"]["same_actor_attempt_fixed_diagnostic_correspondence"]
    assert not episode["whole_check_verified"] and "raw" not in result
