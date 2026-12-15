"""REQ-11 소비 소스 계약 줄 단위 도출 도구와 0.30.0 adapter 데이터 행의 직접 시험.

실제 설치 bytes 시험은 14회차 export에서 꺼낸 고정 자료(`fixtures/vllm-0.30.0`, `fixtures/vllm-0.31.0`)를 쓰고,
도구가 그 bytes와 검토 기록으로 adapter 데이터 행을 그대로 다시 만드는지 본다. 0.33.0은 2026-12-11 쌍 실측 export의
설치 bytes(`fixtures/vllm-0.33.0`)로 주석 줄 예외가 구간을 옮기지만 stream 생성기 분리로 행이 거부되는 것을 고정한다.
나머지는 합성 소스로 거부 사유를 본다.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from guard.adapters import engine_provider, vllm_consumer_contract_rows as rows_module
from guard.adapters.vllm import REQUEST_BINDING_GPU_IMAGE, VllmAdapter
from tools import req11_release_row as tool

FIXTURES = Path(__file__).parent / "fixtures"
ASSETS = Path(rows_module.__file__).with_name("assets")
REVIEW_NAME = "vllm_req11_030_consumer_review.json"
SIDE_BARE = "vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40"
REF_IMAGE = "docker.io/" + REQUEST_BINDING_GPU_IMAGE
SIDE_IMAGE = "docker.io/" + SIDE_BARE
# The 0.33.0 manifest of the 2026-12-11 0.32.0 -> 0.33.0 pair campaign export (fixtures/vllm-0.33.0).
IMAGE_033 = "docker.io/vllm/vllm-openai@sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3"
IMAGES = {"0.30.0": SIDE_IMAGE, "0.31.0": REF_IMAGE, "0.33.0": IMAGE_033}
PATHS = ("vllm/entrypoints/serve/engine/serving.py", "vllm/entrypoints/openai/chat_completion/serving.py",
         "vllm/entrypoints/openai/chat_completion/protocol.py")


def _record(raw):
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "base64": base64.b64encode(raw).decode()}


def _doc(files, image):
    return {"schema": "byul-image-sources/1", "python": "3.12.3", "roots": ["/x"], "image": image,
            "files": {path: None if raw is None else _record(raw) for path, raw in files.items()}}


def _installed(release):
    folder = FIXTURES / f"vllm-{release}"
    provenance = json.loads((folder / "PROVENANCE.json").read_bytes())["files"]
    out = {}
    for path in PATHS:
        raw = (folder / (path + ".txt")).read_bytes()
        row = provenance[path + ".txt"]
        assert row["source"] == path and row["sha256"] == hashlib.sha256(raw).hexdigest()
        assert row["image"] == IMAGES[release]
        out[path] = raw
    return out


def _reference_contract():
    return VllmAdapter().request_binding_contract(REQUEST_BINDING_GPU_IMAGE, "0.31.0")


def _review_bytes():
    return (ASSETS / REVIEW_NAME).read_bytes()


def _run(review_record=None, *, side=None, reference=None, name=REVIEW_NAME, side_version="0.30.0"):
    return tool.review(_doc(reference or _installed("0.31.0"), REF_IMAGE), _doc(side or _installed("0.30.0"), SIDE_IMAGE),
                       reference_contract=_reference_contract(), reference_version="0.31.0", side_version=side_version,
                       review_record=review_record, review_record_name=name)


def _codes(report):
    return [r["code"] for r in report["refusals"]]


def _edited_review(change):
    record = json.loads(_review_bytes())
    change(record)
    return json.dumps(record).encode()


# --- installed bytes of the 14th export ---------------------------------------------------------------

def test_installed_fixtures_are_the_reviewed_031_contract_bytes():
    contract = _reference_contract()
    installed = _installed("0.31.0")
    assert [(s["path"], s["sha256"]) for s in contract["sources"]] == [
        (path, hashlib.sha256(installed[path]).hexdigest()) for path in PATHS]


def test_tool_reproduces_the_committed_030_row_from_installed_bytes_and_review():
    report = _run(_review_bytes())
    assert report["refusals"] == []
    committed = json.loads((ASSETS / "vllm_consumer_contract_rows.json").read_bytes())["rows"]
    assert [row for row in committed if row["version"] == "0.30.0"] == [report["candidate_row"]]
    # Every executable contract line is identical; the one docstring line is reported.
    assert {r["status"] for r in report["contract_lines"]} == {"IDENTICAL", "DOCSTRING_LINES_DIFFER"}
    assert report["contract_docstring_lines"] == [
        {"path": PATHS[0], "reference_line": 123, "side_line": 120}]
    assert [s["qualname"] for s in report["scopes"]] == [
        "BaseServing._base_request_id", "OpenAIServingChat._create_chat_completion",
        "OpenAIServingChat.chat_completion_stream_generator", "OpenAIServingChat.chat_completion_full_generator",
        "ChatCompletionRequest"]
    assert all(s["regions"] for s in report["scopes"])
    assert report["review_record_sha256"] == hashlib.sha256(_review_bytes()).hexdigest()


def test_without_a_review_every_changed_scope_is_refused():
    report = _run(None, name=None)
    assert report["candidate_row"] is None
    assert _codes(report) == ["ENCLOSING_CHANGE_UNREVIEWED"] * 5


def test_an_affecting_judgment_refuses_the_row():
    record = _edited_review(lambda r: r["scopes"][2]["regions"][2].update(judgment="affecting"))
    report = _run(record)
    assert report["candidate_row"] is None and _codes(report) == ["ENCLOSING_CHANGE_AFFECTS_REQUEST"]


def test_a_missing_reviewed_region_leaves_that_change_unreviewed():
    record = _edited_review(lambda r: r["scopes"][2]["regions"].pop(1))
    report = _run(record)
    assert report["candidate_row"] is None
    assert set(_codes(report)) == {"ENCLOSING_CHANGE_UNREVIEWED"}
    assert all(r["qualname"] == "OpenAIServingChat.chat_completion_stream_generator" for r in report["refusals"])


def test_review_bound_to_other_scope_bytes_is_not_accepted():
    record = _edited_review(lambda r: r["scopes"][4].update(side_sha256="0" * 64))
    report = _run(record)
    assert [(r["code"], r.get("reason")) for r in report["refusals"]] == [
        ("ENCLOSING_CHANGE_UNREVIEWED", "reviewed scope bytes differ")]


def test_stale_scope_or_region_and_invalid_or_mismatched_records_are_refused():
    def extra_scope(r):
        r["scopes"].append(dict(r["scopes"][0], qualname="BaseServing.other"))
    assert "REVIEW_RECORD_STALE" in _codes(_run(_edited_review(extra_scope)))

    def extra_region(r):
        r["scopes"][1]["regions"].append(dict(r["scopes"][1]["regions"][0], reference_lines=[300, 301],
                                              side_lines=[290, 291]))
    assert _codes(_run(_edited_review(extra_region))) == ["REVIEW_RECORD_STALE"]
    assert _codes(_run(_edited_review(lambda r: r.update(reviewer=" ")))) == ["REVIEW_RECORD_INVALID"]
    assert _codes(_run(_edited_review(lambda r: r["scopes"][0]["regions"][0].update(reasoning="")))) == [
        "REVIEW_RECORD_INVALID", "ENCLOSING_CHANGE_UNREVIEWED"]
    assert _codes(_run(_edited_review(lambda r: r["side"].update(version="0.29.0")))) == [
        "REVIEW_RECORD_TARGET_MISMATCH"]
    assert _codes(_run(b"not json")) == ["REVIEW_RECORD_INVALID"]


def test_reference_export_must_be_the_reviewed_contract_bytes():
    reference = _installed("0.31.0")
    reference[PATHS[1]] = reference[PATHS[1]] + b"\n"
    report = _run(_review_bytes(), reference=reference)
    assert "REFERENCE_IMAGE_MISMATCH" in _codes(report) and report["candidate_row"] is None


def test_side_contract_line_change_is_refused_not_reviewed():
    side = _installed("0.30.0")
    side[PATHS[1]] = side[PATHS[1]].replace(b'f"chatcmpl-{self._base_request_id(', b'f"chat-{self._base_request_id(', 1)
    report = _run(_review_bytes(), side=side)
    assert {"code": "CONTRACT_LINES_UNMAPPED", "path": PATHS[1], "lines": "291-317"} in report["refusals"]
    assert report["candidate_row"] is None


# --- installed 0.33.0 bytes of the 2026-12-11 pair export ----------------------------------------------

def test_033_installed_bytes_map_every_range_but_the_split_stream_generator_refuses_the_row():
    """0.31.0 -> 0.33.0: the comment-only exception maps 743-760, yet no row is derived.

    0.33.0 drops the trailing comment line 760, so only the comment-only exception maps that range. It
    also splits OpenAIServingChat.chat_completion_stream_generator into an SSE-serializing wrapper and
    chat_completion_stream_generator_raw; the two stream ranges now lie in the latter, outside the
    reference scope's same-name counterpart, and the tool refuses instead of reviewing a different scope.
    """
    report = tool.review(_doc(_installed("0.31.0"), REF_IMAGE), _doc(_installed("0.33.0"), IMAGE_033),
                         reference_contract=_reference_contract(), reference_version="0.31.0",
                         side_version="0.33.0")
    stream = "OpenAIServingChat.chat_completion_stream_generator"
    assert [(r["path"], r["reference_lines"], r["status"], r.get("side_lines"), r["scope"])
            for r in report["contract_lines"]] == [
        (PATHS[0], "119-129", "IDENTICAL", "132-142", "BaseServing._base_request_id"),
        (PATHS[1], "291-317", "IDENTICAL", "320-346", "OpenAIServingChat._create_chat_completion"),
        (PATHS[1], "554-565", "IDENTICAL", "608-619", stream),
        (PATHS[1], "743-760", "COMMENT_LINES_DIFFER", "779-795", stream),
        (PATHS[1], "1190-1201", "IDENTICAL", "1140-1151", "OpenAIServingChat.chat_completion_full_generator"),
        (PATHS[2], "391-400", "IDENTICAL", "411-420", "ChatCompletionRequest"),
        (PATHS[2], "416-423", "IDENTICAL", "436-443", "ChatCompletionRequest"),
        (PATHS[2], "446-452", "IDENTICAL", "475-481", "ChatCompletionRequest")]
    assert report["contract_docstring_lines"] == []
    assert report["contract_comment_lines"] == [
        {"path": PATHS[1], "reference_lines": "743-760", "side_lines": "779-795",
         "reference_comment_lines": [747, 758, 760], "side_comment_lines": [783, 794]}]
    assert [s["lines"] for s in report["side_sources"]] == [
        "132-142", "320-346,608-619,779-795,1140-1151", "411-420,436-443,475-481"]
    scope = next(s for s in report["scopes"] if s["qualname"] == stream)
    assert (scope["reference_span"], scope["side_span"]) == ("460-931", "472-507")
    assert [r for r in report["refusals"] if r["code"] == "CONTRACT_LINES_OUTSIDE_SCOPE"] == [
        {"code": "CONTRACT_LINES_OUTSIDE_SCOPE", "path": PATHS[1], "qualname": stream, "side_lines": "608-619"},
        {"code": "CONTRACT_LINES_OUTSIDE_SCOPE", "path": PATHS[1], "qualname": stream, "side_lines": "779-795"}]
    assert {r["code"] for r in report["refusals"]} == {"CONTRACT_LINES_OUTSIDE_SCOPE", "ENCLOSING_CHANGE_UNREVIEWED"}
    assert report["candidate_row"] is None


# --- synthetic sources ----------------------------------------------------------------------------------

REF = (
    "import uuid\n"                                   # 1
    "\n"                                              # 2
    "\n"                                              # 3
    "class Serving:\n"                                # 4
    "    @staticmethod\n"                             # 5
    "    def request_id(header, body):\n"             # 6
    '        """Pick the id."""\n'                    # 7
    "        if header is not None:\n"                # 8
    "            return header\n"                     # 9
    "        return body or uuid.uuid4().hex\n"       # 10
    "\n"                                              # 11
    "    def respond(self, header, body):\n"          # 12
    "        rid = self.request_id(header, body)\n"   # 13
    '        return {"id": "chatcmpl-" + rid}\n'      # 14
)
LINES = "5-10,13-14"


def _contract(text=REF, lines=LINES, path="pkg/serving.py"):
    return {"profile": tool.CONTRACT_PROFILE, "engine_version": "1.1.0", "image_digest": "x/y@sha256:" + "a" * 64,
            "id_prefix": "chatcmpl-", "sources": [{"path": path, "sha256": hashlib.sha256(text.encode()).hexdigest(),
                                                   "lines": lines}]}


def _synthetic(side_text, *, ref_text=REF, lines=LINES, record=None, ref_image="x/y@sha256:" + "a" * 64,
               side_image="x/y@sha256:" + "b" * 64):
    files = lambda text: {"pkg/serving.py": None if text is None else text.encode()}
    return tool.review(_doc(files(ref_text), ref_image), _doc(files(side_text), side_image),
                       reference_contract=_contract(ref_text, lines), reference_version="1.1.0",
                       side_version="1.0.0", review_record=record, review_record_name="r.json")


def _synthetic_review(scopes):
    return json.dumps({"schema": tool.REVIEW_SCHEMA, "reviewer": "Claude / B 검토 면제(사용자 결정 5, 2026-11-12)",
                       "reference": {"version": "1.1.0", "image": "x/y@sha256:" + "a" * 64},
                       "side": {"version": "1.0.0", "image": "x/y@sha256:" + "b" * 64},
                       "scopes": scopes}).encode()


def test_shifted_identical_lines_need_no_review_and_keep_every_contract_field():
    side = "# header\n\n" + REF
    report = _synthetic(side)
    assert report["refusals"] == []
    row = report["candidate_row"]
    assert row["contract"]["sources"][0]["lines"] == "7-12,15-16"
    assert row["contract"]["id_prefix"] == "chatcmpl-"
    assert "engine_version" not in row["contract"] and "image_digest" not in row["contract"]
    assert row["images"] == ["x/y@sha256:" + "b" * 64, "docker.io/x/y@sha256:" + "b" * 64]
    assert row["review_record"] is None and row["review_record_sha256"] is None
    assert all(not s["changed"] for s in row["basis"]["scopes"])


def test_docstring_only_contract_line_is_reported_and_its_scope_needs_review():
    side = REF.replace('"""Pick the id."""', '"""Pick the id"""')
    report = _synthetic(side)
    assert report["contract_docstring_lines"] == [{"path": "pkg/serving.py", "reference_line": 7, "side_line": 7}]
    assert _codes(report) == ["ENCLOSING_CHANGE_UNREVIEWED"]
    scope = report["scopes"][0]
    assert scope["qualname"] == "Serving.request_id" and scope["reference_span"] == "5-10"
    assert [(r["reference_lines"], r["side_lines"]) for r in scope["regions"]] == [([7, 8], [7, 8])]
    record = _synthetic_review([{"path": "pkg/serving.py", "qualname": "Serving.request_id",
                                 "reference_sha256": scope["reference_sha256"], "side_sha256": scope["side_sha256"],
                                 "regions": [{"reference_lines": [7, 8], "side_lines": [7, 8], "change": "docstring",
                                              "judgment": "non_affecting", "reasoning": "no runtime effect"}]}])
    accepted = _synthetic(side, record=record)
    assert accepted["refusals"] == [] and accepted["candidate_row"]["review_record"] == "r.json"


def test_changed_code_line_inside_the_contract_is_unmapped():
    report = _synthetic(REF.replace("return header\n", "return header.strip()\n"))
    assert {"code": "CONTRACT_LINES_UNMAPPED", "path": "pkg/serving.py", "lines": "5-10"} in report["refusals"]
    assert report["candidate_row"] is None


def test_comment_lines_are_tokenizer_comments_alone_on_their_line():
    text = "x = 1  # trailing\n# alone\n    # indented\ns = '# not a comment'\nt = '''\n# inside a string\n'''\n"
    assert tool.comment_lines(text) == {2, 3}


def test_inserted_or_changed_comment_line_maps_the_range_and_its_scope_needs_review():
    side = REF.replace("            return header\n", "            # the header wins\n            return header\n")
    report = _synthetic(side)
    assert [(r["reference_lines"], r["status"], r["side_lines"]) for r in report["contract_lines"]] == [
        ("5-10", "COMMENT_LINES_DIFFER", "5-11"), ("13-14", "IDENTICAL", "14-15")]
    assert report["contract_comment_lines"] == [
        {"path": "pkg/serving.py", "reference_lines": "5-10", "side_lines": "5-11",
         "reference_comment_lines": [], "side_comment_lines": [9]}]
    assert _codes(report) == ["ENCLOSING_CHANGE_UNREVIEWED"]
    scope = report["scopes"][0]
    assert scope["qualname"] == "Serving.request_id" and (scope["reference_span"], scope["side_span"]) == ("5-10", "5-11")
    assert scope["regions"] == [
        {"tag": "insert", "reference_lines": [9, 9], "side_lines": [9, 10],
         "reference_sha256": hashlib.sha256(b"").hexdigest(),
         "side_sha256": hashlib.sha256(b"            # the header wins\n").hexdigest()}]
    record = _synthetic_review([{"path": "pkg/serving.py", "qualname": "Serving.request_id",
                                 "reference_sha256": scope["reference_sha256"], "side_sha256": scope["side_sha256"],
                                 "regions": [{"reference_lines": [9, 9], "side_lines": [9, 10], "change": "comment",
                                              "judgment": "non_affecting", "reasoning": "no runtime effect"}]}])
    accepted = _synthetic(side, record=record)
    assert accepted["refusals"] == []
    row = accepted["candidate_row"]
    assert row["contract"]["sources"][0]["lines"] == "5-11,14-15"
    assert row["basis"]["contract_comment_lines"] == report["contract_comment_lines"]
    assert "(docstring-only and comment-only lines excepted)" in row["basis"]["comparison"]

    # A changed comment text at the same place maps the same way and is reported on both sides.
    ref = side
    changed = ref.replace("# the header wins", "# header first")
    report = _synthetic(changed, ref_text=ref, lines="5-11,14-15")
    assert [(r["status"], r["side_lines"]) for r in report["contract_lines"]] == [
        ("COMMENT_LINES_DIFFER", "5-11"), ("IDENTICAL", "14-15")]
    assert report["contract_comment_lines"][0]["reference_comment_lines"] == [9]
    assert report["contract_comment_lines"][0]["side_comment_lines"] == [9]


def test_rows_without_a_comment_exception_keep_the_earlier_basis():
    row = _synthetic("# header\n\n" + REF)["candidate_row"]
    assert "contract_comment_lines" not in row["basis"]
    assert "(docstring-only lines excepted)" in row["basis"]["comparison"]


def test_a_changed_or_commented_out_code_line_still_breaks_the_comment_exception():
    both = REF.replace("            return header\n", "            # the header wins\n            return header.strip()\n")
    report = _synthetic(both)
    assert {"code": "CONTRACT_LINES_UNMAPPED", "path": "pkg/serving.py", "lines": "5-10"} in report["refusals"]
    assert report["contract_comment_lines"] == [] and report["candidate_row"] is None

    commented = REF.replace("        rid = self.request_id(header, body)\n", "        # rid = self.request_id(header, body)\n")
    report = _synthetic(commented)
    assert {"code": "CONTRACT_LINES_UNMAPPED", "path": "pkg/serving.py", "lines": "13-14"} in report["refusals"]
    assert report["candidate_row"] is None


def test_a_hash_line_inside_a_string_literal_is_code_not_a_comment():
    ref = 'class Serving:\n    def respond(self):\n        text = """\n# a\n"""\n        return text\n'
    side = ref.replace("# a\n", "# b\n")
    assert tool.comment_lines(ref) == tool.comment_lines(side) == set()
    report = _synthetic(side, ref_text=ref, lines="3-6")
    assert {"code": "CONTRACT_LINES_UNMAPPED", "path": "pkg/serving.py", "lines": "3-6"} in report["refusals"]
    assert report["contract_comment_lines"] == [] and report["candidate_row"] is None


def test_a_repeated_contract_block_is_ambiguous():
    side = REF + "\n\nclass Other:\n    def respond(self, header, body):\n" \
                 "        rid = self.request_id(header, body)\n        return {\"id\": \"chatcmpl-\" + rid}\n"
    report = _synthetic(side)
    assert {"code": "CONTRACT_LINES_AMBIGUOUS", "path": "pkg/serving.py", "lines": "13-14"} in report["refusals"]


def test_renamed_enclosing_function_is_absent_even_with_equal_lines():
    side = REF.replace("def respond(", "def answer(")
    report = _synthetic(side)
    assert {"code": "ENCLOSING_SCOPE_ABSENT", "path": "pkg/serving.py", "qualname": "Serving.respond"} in report["refusals"]


def test_changed_code_outside_contract_lines_in_the_same_function_needs_review():
    side = REF.replace("        rid = self.request_id(header, body)\n",
                       "        self.count = 1\n        rid = self.request_id(header, body)\n")
    report = _synthetic(side)
    assert _codes(report) == ["ENCLOSING_CHANGE_UNREVIEWED"]
    assert report["scopes"][1]["regions"] == [
        {"tag": "insert", "reference_lines": [13, 13], "side_lines": [13, 14],
         "reference_sha256": hashlib.sha256(b"").hexdigest(),
         "side_sha256": hashlib.sha256(b"        self.count = 1\n").hexdigest()}]


def test_side_file_problems_are_refused():
    assert "MISSING" in _codes(_synthetic(None))
    bad = _doc({"pkg/serving.py": REF.encode()}, "x/y@sha256:" + "b" * 64)
    bad["files"]["pkg/serving.py"]["sha256"] = "0" * 64
    report = tool.review(_doc({"pkg/serving.py": REF.encode()}, "x/y@sha256:" + "a" * 64), bad,
                         reference_contract=_contract(), reference_version="1.1.0", side_version="1.0.0")
    assert "HASH_MISMATCH" in _codes(report)
    assert _codes(_synthetic(REF.replace("\n", "\r\n"))) == ["SOURCE_UNPARSABLE", "NO_CONTRACT_LINES"]
    assert "SIDE_IS_REFERENCE" in _codes(_synthetic(REF, side_image="docker.io/x/y@sha256:" + "a" * 64))
    assert "IMAGE_NOT_PINNED" in _codes(_synthetic(REF, side_image="x/y:latest"))


def test_reference_export_of_another_image_than_the_contract_is_refused():
    report = _synthetic(REF, ref_image="x/z@sha256:" + "c" * 64)
    assert "REFERENCE_IMAGE_NOT_CONTRACT_IMAGE" in _codes(report)


def test_wrong_reference_contract_profile_is_refused_before_reading_sources():
    report = tool.review({}, {}, reference_contract={"profile": "request-info-v1"}, reference_version="1",
                         side_version="0")
    assert _codes(report) == ["REFERENCE_CONTRACT_UNAVAILABLE"]


def test_scope_names_follow_nested_definitions_inside_compound_statements():
    import ast
    tree = ast.parse("class A:\n    if True:\n        def f(self):\n            def g():\n                pass\n"
                     "    try:\n        pass\n    except Exception:\n        def h(self):\n            pass\n")
    assert [name for name, _ in tool.scopes(tree)] == ["A", "A.f", "A.f.g", "A.h"]
    assert tool.enclosing(tree, 5, 5, 10)[0] == "A.f.g"
    assert tool.enclosing(tree, 1, 10, 10)[0] == "A"
    assert tool.enclosing(ast.parse("x = 1\n"), 1, 1, 1) == (tool.MODULE_SCOPE, 1, 1)


# --- adapter data row ---------------------------------------------------------------------------------

@pytest.mark.parametrize("image", [SIDE_BARE, SIDE_IMAGE])
def test_reviewed_030_row_is_served_through_the_provider_with_the_callers_spelling(image):
    adapter = VllmAdapter()
    assert adapter.request_binding_contract(image, "0.30.0") is None  # vllm.py stays unchanged
    contract = engine_provider.evidence_contract(adapter, "request_binding_contract", image, "0.30.0")
    assert contract == engine_provider.get_provider("vllm").evidence_contract("request_binding_contract", image, "0.30.0")
    assert contract["image_digest"] == image and contract["engine_version"] == "0.30.0"
    # The fields the request-binding executor requires before it sends any request.
    assert (contract["profile"], contract["id_prefix"]) == ("request-connection-binding-v1", "chatcmpl-")
    assert contract["consumer_prompt_ids"] is contract["consumer_prompt_text"] is contract["header_precedence"] is True
    assert contract["launch_profiles"] == ["gpu-bounded-v1", "k8s-reference-v1"]
    assert contract["review_record"] == REVIEW_NAME
    assert contract["review_record_sha256"] == hashlib.sha256(_review_bytes()).hexdigest()
    reference = adapter.request_binding_contract(REQUEST_BINDING_GPU_IMAGE, "0.31.0")
    assert [s["path"] for s in contract["sources"]] == [s["path"] for s in reference["sources"]]


@pytest.mark.parametrize(("image", "version"), [
    (SIDE_BARE, "0.31.0"), (SIDE_BARE, "0.32.0"), ("index.docker.io/" + SIDE_BARE, "0.30.0"),
    (REQUEST_BINDING_GPU_IMAGE, "0.30.0"), ("vllm/vllm-openai@sha256:" + "0" * 64, "0.30.0")])
def test_row_does_not_extend_to_other_images_or_versions(image, version):
    assert engine_provider.evidence_contract(VllmAdapter(), "request_binding_contract", image, version) is None


def test_row_serves_only_its_own_contract_name_and_adapter_answers_win():
    adapter = VllmAdapter()
    # The OBS-09 0.30.0 row comes from its own reviewed rows (vllm_native_log_rows), never from these.
    assert rows_module.reviewed_contract("native_log_contract", SIDE_BARE, "0.30.0") is None
    assert "review_record" not in engine_provider.evidence_contract(adapter, "native_log_contract", SIDE_BARE, "0.30.0")
    assert rows_module.reviewed_contract("request_binding_contract", SIDE_BARE) is None
    reviewed = engine_provider.evidence_contract(adapter, "request_binding_contract", REQUEST_BINDING_GPU_IMAGE, "0.31.0")
    assert reviewed == adapter.request_binding_contract(REQUEST_BINDING_GPU_IMAGE, "0.31.0")
    assert "review_record" not in reviewed


def test_request_binding_executor_verifies_the_030_source_contract_from_the_row(tmp_path):
    from guard.executors.kubernetes_request_binding import KubernetesRequestBindingExecutor
    from tests.builders import baseline_pack, environment
    from tests.test_kubernetes_request_binding import World, target
    from tests.test_request_binding import VALUES

    env = environment(engine={"name": "vllm", "version": "0.30.0", "image_digest": SIDE_BARE},
                      model={"id": "EXAMPLE-repository-id", "revision": "EXAMPLE-revision"})
    value = target(env)
    value["observed_version"] = "0.30.0"
    value["engine"]["image_digest"] = SIDE_BARE
    value["kubernetes"]["engine"].update(image=SIDE_BARE, image_id=SIDE_BARE)
    world = World(value)
    path = tmp_path / "target.json"
    path.write_text(json.dumps(value))
    draft = KubernetesRequestBindingExecutor({"target": str(path)}, runner=world.runner).run(
        baseline_pack().checks["REQ-11"], env, VALUES, VllmAdapter(), tmp_path / "work")
    assert draft.observations["source_contract_verified"].value is True
    # The CPU fixture launch is not one of the row's reviewed launches, so nothing is sent.
    assert draft.observations["profile_supported"].value is False and not world.packets


def test_committed_review_record_is_complete_and_judged_non_affecting():
    record = json.loads(_review_bytes())
    assert record["reviewer"] == "Claude / B 검토 면제(사용자 결정 5, 2026-11-12)"
    regions = [r for s in record["scopes"] for r in s["regions"]]
    assert regions and all(r["judgment"] == "non_affecting" and r["reasoning"] and r["change"] for r in regions)


def test_a_changed_or_unjudged_review_record_serves_no_row(monkeypatch, tmp_path):
    committed = json.loads((ASSETS / "vllm_consumer_contract_rows.json").read_bytes())

    def serve(review, *, rebind=False):
        data = json.loads(json.dumps(committed))
        if rebind:  # a row re-bound to the edited record's bytes: only the judgments can refuse it
            data["rows"][0]["review_record_sha256"] = hashlib.sha256(review).hexdigest()
        (tmp_path / REVIEW_NAME).write_bytes(review)
        (tmp_path / "vllm_consumer_contract_rows.json").write_text(json.dumps(data))
        monkeypatch.setattr(rows_module, "ASSETS", tmp_path)
        monkeypatch.setattr(rows_module, "ROWS", tmp_path / "vllm_consumer_contract_rows.json")
        rows_module.rows.cache_clear()
        try:
            return rows_module.reviewed_contract("request_binding_contract", SIDE_BARE, "0.30.0")
        finally:
            rows_module.rows.cache_clear()
    assert serve(_review_bytes()) is not None
    assert serve(_review_bytes() + b"\n") is None
    assert serve(_review_bytes() + b"\n", rebind=True) is not None
    affecting = _edited_review(lambda r: r["scopes"][0]["regions"][0].update(judgment="affecting"))
    assert serve(affecting, rebind=True) is None
    rows_module.rows.cache_clear()
