"""Retain the independent stderr and derived OBS-02 rejection episode together."""

from pathlib import Path

from guard.models import canonical_json, sha256_hex

from .native_b.parser_evidence import configuration_episode_evidence_files
from .native_b.stderr_pipe import replay_stderr_pipe_files, stderr_pipe_evidence_files
from .native_b.supply import write_assets_bundle
from .obs02_startup_control import prepare_selected_startup


def retain_selected_rejection_originals(store, plan_ref, env, target, *, normal_arguments, normal_launch, attempt_id,
                                       cli_envelope, stderr_config, stderr_envelope, exit_bundle, directory,
                                       worker_bundles=(), termination_bundles=()):
    """Bind the original reader and exit independently before deriving any OBS-02 evidence."""
    selected = prepare_selected_startup(store, plan_ref, env, target, normal_arguments=normal_arguments,
                                        normal_launch=normal_launch, attempt_id=attempt_id)
    pipe = stderr_pipe_evidence_files(stderr_envelope, config=stderr_config, preparation=selected,
                                      case="configuration_parse_rejection", exit_bundle=exit_bundle)
    pipe_raw = pipe["receipt_raw"]
    pipe_pin = sha256_hex(pipe_raw)
    pipe_review = replay_stderr_pipe_files(
        {"stderr-pipe-receipt.json": pipe_raw, **pipe["private_files"]}, receipt_sha256=pipe_pin)
    episode = configuration_episode_evidence_files(
        cli_envelope, preparation=selected, error_original=pipe_review["error_original"], exit_bundle=exit_bundle,
        worker_bundles=worker_bundles, termination_bundles=termination_bundles)
    episode_raw = episode["receipt_raw"]
    archive = {
        "schema": "guard-sglang-obs02-selected-rejection-originals/1",
        "plan": plan_ref.model_dump(mode="json"), "attempt_id": attempt_id,
        "preparation_sha256": sha256_hex(canonical_json(selected)), "version": selected["version"],
        "original_pipe_receipt_sha256": pipe_pin, "derived_episode_receipt_sha256": sha256_hex(episode_raw),
        "pipe_original_usable": pipe_review["collection_usable"], "pipe_missing": pipe_review["missing"],
        "episode_missing": episode["review"]["missing"], "whole_check_verified": False,
    }
    root = Path(directory).absolute()
    if root.parent != root.parent.resolve():
        raise ValueError("SGLANG_OBS02_REJECTION_ARCHIVE_PATH_INVALID")
    root.mkdir(mode=0o700)
    write_assets_bundle({"stderr-pipe-receipt.json": pipe_raw}, pipe["private_files"], root / "pipe-originals")
    write_assets_bundle({"episode-receipt.json": episode_raw}, episode["private_files"], root / "episode")
    manifest = canonical_json(archive)
    write_assets_bundle({"selected-rejection-originals.json": manifest}, {}, root / "manifest")
    return {**archive, "manifest_sha256": sha256_hex(manifest)}
