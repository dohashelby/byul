import json

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.cli import main
from guard_sglang.obs02_episode_archive import review_episode_archive
from guard_sglang.obs09_chain import _archive_path
from test_native_b_parser_evidence import make
from test_native_c_log_originals import graph


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_selected_obs03_cli_preserves_original_graph(tmp_path, version):
    store, evidence, result, report, _ = graph(tmp_path, version, "complete")
    report_file, evidence_file, output = (tmp_path / name for name in ("report.json", "evd.json", "review.json"))
    for path, obj in ((report_file, report), (evidence_file, evidence)):
        path.write_bytes(canonical_json(obj.ref().model_dump(mode="json")))
    main(["review-saved-log", "--store", str(store.root), "--report-ref", str(report_file),
          "--evidence-ref", str(evidence_file), "--out", str(output)])
    review = json.loads(output.read_bytes())
    assert review["original_result_ref"] == result.ref().model_dump(mode="json")
    assert not review["official_report"] and not review["whole_check_verified"]


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_obs02_directory_uses_pinned_episode_and_same_attempt(tmp_path, monkeypatch, version):
    _, settings, bundle, originals = make(tmp_path, monkeypatch, version, False)
    root = tmp_path / "archive"
    root.mkdir()
    for name, raw in originals.items():
        (root / name).write_bytes(raw)
    selected = settings["preparation"]
    fields = ("version", "environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256")
    scope = {key: selected[key] for key in fields}
    digest = sha256_hex(bundle["receipt_raw"])
    assert review_episode_archive(root, digest, **scope)["observations"] == bundle["observations"]
    with pytest.raises(ValueError, match="SCOPE_CHANGED"):
        review_episode_archive(root, digest, **{**scope, "attempt_sha256": "0" * 64})
    (root / "unexpected.txt").write_text("EXAMPLE")
    with pytest.raises(ValueError, match="FILES_INVALID"):
        review_episode_archive(root, digest, **scope)


def test_obs09_stage_references_are_confined_to_the_archive(tmp_path):
    assert _archive_path(tmp_path, "stage.json") == tmp_path / "stage.json"
    with pytest.raises(ValueError, match="REFERENCE_OUTSIDE_ARCHIVE"):
        _archive_path(tmp_path, "../stage.json")
    with pytest.raises(ValueError, match="REFERENCE_OUTSIDE_ARCHIVE"):
        _archive_path(tmp_path, str(tmp_path.parent / "stage.json"))
