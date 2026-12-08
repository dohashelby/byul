"""OBS-09 판본 후보 행 검토 도구의 직접 시험. 합성 image-sources 문서만 쓰고 실제 vLLM bytes는 넣지 않는다."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from tools import obs09_release_row as tool

REF_IMAGE = "docker.io/vllm/vllm-openai@sha256:" + "a" * 64
SIDE_IMAGE = "docker.io/vllm/vllm-openai@sha256:" + "b" * 64

LOGGER = (
    '"""Synthetic logger."""\n'          # 1
    "import logging\n"                    # 2
    "\n"                                  # 3
    "DEFAULT_LOGGING_CONFIG = {\n"        # 4
    '    "level": "INFO",\n'              # 5
    "}\n"                                 # 6
    "\n"                                  # 7
    "\n"                                  # 8
    "def configure(level):\n"             # 9
    '    """Configure the root."""\n'     # 10
    '    root = logging.getLogger("x")\n' # 11
    "    root.setLevel(level)\n"          # 12
    "    return root\n"                   # 13
)
FORMATTER = (
    "import logging\n"                                  # 1
    "\n"                                                # 2
    "\n"                                                # 3
    "class Formatter(logging.Formatter):\n"             # 4
    "    def format(self, record):\n"                   # 5
    "        text = super().format(record)\n"           # 6
    '        return text.replace("\\n", "\\r\\n")\n'    # 7
    "\n"                                                # 8
    "    def other(self):\n"                            # 9
    "        return 1\n"                                # 10
)
REQUEST_LOGGER = (
    "import logging\n"                                  # 1
    "\n"                                                # 2
    "logger = logging.getLogger(__name__)\n"            # 3
    "\n"                                                # 4
    "\n"                                                # 5
    "class RequestLogger:\n"                            # 6
    "    def log_inputs(self, request_id, params):\n"   # 7
    "        logger.info(\n"                            # 8
    '            "Received request %s: params: %s",\n'  # 9
    "            request_id,\n"                         # 10
    "            params,\n"                             # 11
    "        )\n"                                       # 12
)
ENTRYPOINT_LOGGER = "from .serve.utils.request_logger import RequestLogger\n"
FILES = {"vllm/logger.py": LOGGER, "vllm/logging_utils/formatter.py": FORMATTER,
         "vllm/entrypoints/serve/utils/request_logger.py": REQUEST_LOGGER,
         "vllm/entrypoints/logger.py": ENTRYPOINT_LOGGER}
LINES = {"vllm/logger.py": "4-6,9-13", "vllm/logging_utils/formatter.py": "5-7",
         "vllm/entrypoints/serve/utils/request_logger.py": "7-12"}
REFERENCE_LINE = 8


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _record(text):
    raw = text.encode()
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "base64": base64.b64encode(raw).decode()}


def _doc(files, image):
    return {"schema": "byul-image-sources/1", "python": "3.12.3", "roots": ["/x"], "image": image,
            "files": {path: None if text is None else _record(text) for path, text in files.items()}}


def _contract(files=FILES):
    sources = [{"path": path, "sha256": _sha(files[path]), "lines": lines} for path, lines in LINES.items()]
    return {"profile": "request-info-v1", "version": "1", "level": "INFO", "color": False, "max_log_len": 512,
            "logger_sha256": sources[0]["sha256"], "formatter_sha256": sources[1]["sha256"],
            "environment": {"VLLM_CONFIGURE_LOGGING": "1"}, "custom_config_allowed": False, "sources": sources}


def _review(side_files, *, reference_files=FILES, contract=None, known=None, side_doc=None):
    return tool.review(_doc(reference_files, REF_IMAGE), side_doc or _doc(side_files, SIDE_IMAGE),
                       reference_contract=contract or _contract(), reference_version="0.31.0",
                       side_version="0.30.0", reference_line=REFERENCE_LINE, known_side_pins=known)


def _codes(report):
    return {r["code"] for r in report["refusals"]}


def test_identical_bytes_give_candidate_row():
    report = _review(dict(FILES))
    assert report["refusals"] == []
    assert {(f["qualname"], f["status"]) for f in report["functions"]} == {
        ("DEFAULT_LOGGING_CONFIG", "IDENTICAL"), ("configure", "IDENTICAL"),
        ("Formatter.format", "IDENTICAL"), ("RequestLogger.log_inputs", "IDENTICAL")}
    row = report["candidate_row"]
    assert row["candidate"] is True and row["pin_status"] == "candidate_pin" and row["version"] == "0.30.0"
    assert row["images"] == ["vllm/vllm-openai@sha256:" + "b" * 64, SIDE_IMAGE]
    assert row["request_logger_line"] == REFERENCE_LINE
    assert row["contract"]["sources"] == _contract()["sources"]
    assert report["side"]["files"]["vllm/entrypoints/logger.py"]["informational"] is True


def test_unrelated_changes_shift_lines_and_take_side_hashes():
    logger = LOGGER.replace("import logging\n", "import logging\nimport os\n\n# note\n", 1)
    formatter = FORMATTER + "\n    def added(self):\n        return 2\n"
    side = {**FILES, "vllm/logger.py": logger, "vllm/logging_utils/formatter.py": formatter}
    report = _review(side)
    assert report["refusals"] == []
    contract = report["candidate_row"]["contract"]
    by_path = {s["path"]: s for s in contract["sources"]}
    assert by_path["vllm/logger.py"] == {"path": "vllm/logger.py", "sha256": _sha(logger), "lines": "7-9,12-16"}
    assert by_path["vllm/logging_utils/formatter.py"]["lines"] == "5-7"
    assert contract["logger_sha256"] == _sha(logger) and contract["formatter_sha256"] == _sha(formatter)
    # The reviewed reference contract itself is not modified.
    assert _contract()["logger_sha256"] == _sha(LOGGER)


def test_text_only_change_widens_lines_and_is_marked():
    logger = LOGGER.replace("    root.setLevel(level)\n", "    # note\n    root.setLevel(level)\n")
    report = _review({**FILES, "vllm/logger.py": logger})
    assert report["refusals"] == []
    row = report["candidate_row"]
    by_path = {s["path"]: s for s in row["contract"]["sources"]}
    # DEFAULT_LOGGING_CONFIG text is identical (kept), configure differs only in text (widened to the node).
    assert by_path["vllm/logger.py"]["lines"] == "4-6,9-14"
    assert row["basis"]["lines_widened_for"] == {"vllm/logger.py": ["configure"]}
    side = {s["path"]: s for s in report["side_sources"]}
    assert side["vllm/logger.py"]["lines_widened_for"] == ["configure"]
    assert "lines_widened_for" not in side["vllm/logging_utils/formatter.py"]


def _header_contract():
    contract = _contract()
    for source in contract["sources"]:
        if source["path"] == "vllm/logging_utils/formatter.py":
            source["lines"] = "4-7"
    return contract


def test_class_header_in_contract_lines_is_compared():
    report = _review(dict(FILES), contract=_header_contract())
    assert report["refusals"] == []
    assert ("Formatter.<header>", "IDENTICAL") in {(f["qualname"], f["status"]) for f in report["functions"]}
    by_path = {s["path"]: s for s in report["candidate_row"]["contract"]["sources"]}
    assert by_path["vllm/logging_utils/formatter.py"]["lines"] == "4-7"


def test_changed_class_base_is_refused():
    formatter = FORMATTER.replace("class Formatter(logging.Formatter):", "class Formatter(logging.LoggerAdapter):")
    report = _review({**FILES, "vllm/logging_utils/formatter.py": formatter}, contract=_header_contract())
    assert report["candidate_row"] is None and "FUNCTION_CHANGED" in _codes(report)
    rows = {f["qualname"]: f["status"] for f in report["functions"]}
    assert rows["Formatter.<header>"] == "CHANGED" and rows["Formatter.format"] == "IDENTICAL"


def test_changed_target_function_is_refused_with_diff(tmp_path):
    changed = LOGGER.replace("root.setLevel(level)", "root.setLevel(level.upper())")
    report = _review({**FILES, "vllm/logger.py": changed})
    assert report["candidate_row"] is None
    row = next(f for f in report["functions"] if f["qualname"] == "configure")
    assert row["status"] == "CHANGED" and row["signature_equal"] is True
    assert "level.upper()" in row["diff"]
    assert "FUNCTION_CHANGED" in _codes(report)


def test_changed_request_line_is_refused():
    changed = REQUEST_LOGGER.replace("params: %s", "params: %r")
    report = _review({**FILES, "vllm/entrypoints/serve/utils/request_logger.py": changed})
    assert report["candidate_row"] is None and "FUNCTION_CHANGED" in _codes(report)


def test_docstring_only_change_is_refused():
    changed = LOGGER.replace("Configure the root.", "Configure the root logger.")
    report = _review({**FILES, "vllm/logger.py": changed})
    row = next(f for f in report["functions"] if f["qualname"] == "configure")
    assert row["status"] == "DOCSTRING_ONLY" and report["candidate_row"] is None
    assert "FUNCTION_DOCSTRING_ONLY" in _codes(report)


def test_missing_file_is_refused():
    report = _review({**FILES, "vllm/entrypoints/serve/utils/request_logger.py": None})
    assert report["candidate_row"] is None
    assert {"MISSING", "FUNCTION_FILE_UNAVAILABLE"} <= _codes(report)
    assert report["side"]["files"]["vllm/entrypoints/serve/utils/request_logger.py"]["status"] == "MISSING"


def test_informational_file_missing_is_not_a_refusal():
    report = _review({**FILES, "vllm/entrypoints/logger.py": None})
    assert report["refusals"] == [] and report["candidate_row"] is not None


def test_hash_mismatch_is_refused():
    doc = _doc(FILES, SIDE_IMAGE)
    doc["files"]["vllm/logging_utils/formatter.py"]["sha256"] = "c" * 64
    report = _review(None, side_doc=doc)
    assert report["candidate_row"] is None and "HASH_MISMATCH" in _codes(report)
    assert report["side"]["files"]["vllm/logging_utils/formatter.py"]["status"] == "HASH_MISMATCH"


def test_size_mismatch_is_refused():
    doc = _doc(FILES, SIDE_IMAGE)
    doc["files"]["vllm/logger.py"]["bytes"] += 1
    assert "HASH_MISMATCH" in _codes(_review(None, side_doc=doc))


def test_reference_export_must_match_reviewed_contract():
    other = {**FILES, "vllm/logger.py": LOGGER + "\n# rebuilt\n"}
    report = _review(dict(FILES), reference_files=other)
    assert report["candidate_row"] is None and "REFERENCE_IMAGE_MISMATCH" in _codes(report)


def test_reference_logger_line_must_match():
    report = tool.review(_doc(FILES, REF_IMAGE), _doc(FILES, SIDE_IMAGE), reference_contract=_contract(),
                         reference_version="0.31.0", side_version="0.30.0", reference_line=65)
    assert "REFERENCE_LOGGER_LINE_MISMATCH" in _codes(report)


def test_known_side_pins_are_cross_checked():
    known = {"sources": _contract()["sources"], "request_logger_line": REFERENCE_LINE}
    assert _review(dict(FILES), known=known)["candidate_row"] is not None
    line = _review(dict(FILES), known={**known, "request_logger_line": 7})
    assert line["candidate_row"] is None and "KNOWN_SIDE_LOGGER_LINE_MISMATCH" in _codes(line)
    pins = [{**s, "sha256": "d" * 64} if s["path"] == "vllm/logger.py" else s for s in known["sources"]]
    sha = _review(dict(FILES), known={**known, "sources": pins})
    assert sha["candidate_row"] is None and "KNOWN_SIDE_PIN_MISMATCH" in _codes(sha)


def test_moved_target_is_refused():
    side = {**FILES, "vllm/logger.py": LOGGER.replace("def configure(level):", "def setup(level):"),
            "vllm/entrypoints/logger.py": "def configure(level):\n    return level\n"}
    report = _review(side)
    row = next(f for f in report["functions"] if f["qualname"] == "configure")
    assert row["status"] == "MOVED" and row["moved_to"] == ["vllm/entrypoints/logger.py"]
    assert report["candidate_row"] is None


def test_unpinned_image_and_same_side_are_refused():
    assert "IMAGE_NOT_PINNED" in _codes(_review(None, side_doc=_doc(FILES, "vllm/vllm-openai:v0.30.0")))
    same = tool.review(_doc(FILES, REF_IMAGE), _doc(FILES, REF_IMAGE), reference_contract=_contract(),
                       reference_version="0.31.0", side_version="0.30.0", reference_line=REFERENCE_LINE)
    assert "SIDE_IS_REFERENCE" in _codes(same)


def test_missing_reference_contract_is_refused():
    report = tool.review(_doc(FILES, REF_IMAGE), _doc(FILES, SIDE_IMAGE), reference_contract=None,
                         reference_version="0.31.0", side_version="0.30.0")
    assert report["candidate_row"] is None and _codes(report) == {"REFERENCE_CONTRACT_UNAVAILABLE"}


def _tree_digest(root: Path):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


@pytest.mark.parametrize(("side_logger", "code"), [(LOGGER, 0), (LOGGER.replace("return root", "return None"), 1)])
def test_main_writes_only_requested_outputs(tmp_path, monkeypatch, side_logger, code):
    adapters = Path(tool.__file__).resolve().parents[1] / "src" / "guard" / "adapters"
    before = _tree_digest(adapters)
    monkeypatch.setattr(tool, "_reference_contract", lambda image, version: _contract())
    monkeypatch.setattr(tool, "_known_side_pins", lambda image, version: None)
    ref, side = tmp_path / "ref.json", tmp_path / "side.json"
    ref.write_text(json.dumps(_doc(FILES, REF_IMAGE)))
    side.write_text(json.dumps(_doc({**FILES, "vllm/logger.py": side_logger}, SIDE_IMAGE)))
    out, diffs = tmp_path / "out" / "report.json", tmp_path / "diffs"
    out.parent.mkdir()
    rc = tool.main(["--reference-sources", str(ref), "--reference-version", "0.31.0", "--side-sources", str(side),
                    "--side-version", "0.30.0", "--reference-line", str(REFERENCE_LINE),
                    "--out", str(out), "--diff-dir", str(diffs)])
    assert rc == code
    report = json.loads(out.read_text())
    assert (report["candidate_row"] is not None) is (code == 0)
    assert "base64" not in out.read_text()
    assert sorted(p.name for p in tmp_path.rglob("*") if p.is_file()) == ["ref.json", "report.json", "side.diff",
                                                                         "side.json"]
    assert _tree_digest(adapters) == before


def test_main_refuses_when_side_version_differs_from_reviewed_replay(tmp_path, monkeypatch):
    monkeypatch.setattr(tool, "_reference_contract", lambda image, version: _contract())

    def known(image, version):
        raise ValueError("saved native log image differs from the declared release")
    monkeypatch.setattr(tool, "_known_side_pins", known)
    ref, side = tmp_path / "ref.json", tmp_path / "side.json"
    ref.write_text(json.dumps(_doc(FILES, REF_IMAGE)))
    side.write_text(json.dumps(_doc(FILES, SIDE_IMAGE)))
    out = tmp_path / "report.json"
    rc = tool.main(["--reference-sources", str(ref), "--reference-version", "0.31.0", "--side-sources", str(side),
                    "--side-version", "0.30.0", "--reference-line", str(REFERENCE_LINE), "--out", str(out)])
    report = json.loads(out.read_text())
    assert rc == 1 and report["candidate_row"] is None
    assert report["refusals"][0]["code"] == "KNOWN_SIDE_PIN_VERSION_MISMATCH"
