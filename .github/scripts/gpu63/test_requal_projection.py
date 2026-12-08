"""REQ-08·09 projection qualification parts (2026-12-08 user decision); no cluster, no GPU.

The controls run the product projections on the EXAMPLE native-input capture of the update tests (installed
CodeTypes and private HMAC fixtures, never a GPU record). Nothing here is a qualification: it fixes how a real
run's product objects become facts, controls and bundles, and that the review recomputes every flag.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

import requal_projection as rp
import requal_run as rq
import stock_capture
from guard.adapters import vllm_native_input_rejection as original
from guard.adapters import vllm_reused_input as reused_projection
from guard.collectors import native_input
from guard.collectors import native_input_rejection_qualification as rejection
from guard.collectors import reused_input_qualification as reused
from guard.executors import kubernetes_input_matrix as matrix
from guard.executors import kubernetes_reused_input_matrix as reused_matrix
from guard.executors import native_input_link as link
from guard.models import load_pack
from tools import campaign_config
from tools import producer_requalification as tool
from tests.test_native_input_capture import captured  # noqa: F401
from tests.test_native_input_rejection import current, facts as original_facts  # noqa: F401
from tests.test_reused_input_matrix import example_pipeline_review

PACK = Path(tool.PACK)


# ------------------------------------------------------------------ identities and the host interpreter


@pytest.mark.parametrize("kind", rp.KINDS)
def test_producer_mirror_equals_the_lookup_and_changes_with_one_byte(kind):
    module = rejection if kind == "native_input_rejection" else reused
    assert rp.tampered_projection_producer(kind) == module.producer()
    root = rp._guard_root()
    for name in rp.PROJECTION_PRODUCER_FILES[kind]:
        raw = bytearray((root / name).read_bytes())
        raw[-1] ^= 0x01
        assert rp.tampered_projection_producer(kind, {name: bytes(raw)})["source_sha256"] != module.producer()["source_sha256"]
    assert set(rp.PRODUCER_FLIP_FILES[kind]) <= set(rp.PROJECTION_PRODUCER_FILES[kind])
    assert len(rp.PRODUCER_FLIP_FILES[kind]) == tool.PROJECTIONS[kind]["producer_flips"]


def test_projection_producers_leave_the_registered_native_and_stock_identities_alone():
    # The projection work edits only the two lookups, which no registered producer digests (2026-12-08).
    from guard.collectors import gpu_input_producers, requal_producers
    assert native_input.producer()["source_sha256"] == "6e606ecf927ed7fa26f1ae4f499f5d08cae6ff525f569566da6edfb170915759"
    edited = {"collectors/native_input_rejection_qualification.py", "collectors/reused_input_qualification.py"}
    assert not edited & set(rq.NATIVE_PRODUCER_FILES)
    assert not edited & set(requal_producers.SAMPLING_LIMITS_SOURCES) and not edited & set(requal_producers.V1_KERNEL_GRAPH_SOURCES)
    consumption = {Path(path).name for path in gpu_input_producers._source_dependencies(())}
    assert not {Path(name).name for name in edited} & consumption


def test_producer_control_refuses_a_stale_identity_through_the_lookup_itself(tmp_path):
    for kind in rp.KINDS:
        facts = rp.producer_control(kind, "vllm", "0.30.0", "EXAMPLE-image", tmp_path / kind)
        assert facts["mirror_equals_current"] is True and all(facts["flips"].values())
        assert facts["stale_row_registered"] is False and facts["stale_row_error"] is None
        # Discriminating: the same scratch registry with the current producer reaches the evidence check and is
        # refused there (its document sets no flag), so the stale outcome is the producer's doing.
        assert facts["intact_row_registered"] is None
        assert facts["intact_row_error"] == {"native_input_rejection": "NATIVE_REJECTION_QUALIFICATION_INVALID",
                                             "reused_input": "REUSED_INPUT_QUALIFICATION_INVALID"}[kind]
        assert b"true" not in (tmp_path / kind / "producer-control.json").read_bytes()


def test_host_runtime_is_the_interpreter_name_and_version():
    assert re.fullmatch(r"[a-z]+-[0-9]+\.[0-9]+\.[0-9]+", rp.host_runtime())


# ------------------------------------------------------------------ inputs


def _native(tmp_path):
    return {"assets": tmp_path / "native-input", "manifest": {"image": "EXAMPLE-image", "session": "EXAMPLE"}}


def test_projection_inputs_take_the_policy_chain_values_and_refuse_other_config_bytes(tmp_path, monkeypatch):
    pack = load_pack(PACK)
    model = tmp_path / "model"
    model.mkdir()
    config = json.dumps({"vocab_size": 151936, "EXAMPLE": True}).encode()
    (model / "config.json").write_bytes(config)
    with pytest.raises(ValueError, match="REQUALIFY_PROJECTION_CONFIG_CHANGED"):
        rp.projection_inputs(pack, model, target_path=tmp_path / "target.json", native=_native(tmp_path), uid=1000)
    real = campaign_config.enterprise_policy_values
    chain, source = real(pack, ("REQ-08", "REQ-09", "SUP-03"))

    def pinned(pack_value, checks):
        values, digest = real(pack_value, checks)
        values = deepcopy(values)
        # EXAMPLE pin of the EXAMPLE config bytes only; every REQ-08·09 value stays the chain's own.
        values["SUP-03"]["approved_supply_files"][rp.CONFIG_FILE] = hashlib.sha256(config).hexdigest()
        return values, digest

    monkeypatch.setattr(campaign_config, "enterprise_policy_values", pinned)
    inputs = rp.projection_inputs(pack, model, target_path=tmp_path / "target.json", native=_native(tmp_path), uid=1000)
    assert inputs["values"] == {"REQ-09": chain["REQ-09"], "REQ-08": chain["REQ-08"]}
    assert inputs["policy_source_sha256"] == source and inputs["vocab_size"] == 151936
    req09, req08 = inputs["settings"]["REQ-09"], inputs["settings"]["REQ-08"]
    assert "reused_token_ids" not in req09 and req08["reused_token_ids"] == list(rq.REUSED_TOKEN_IDS)
    assert req09["native_input_capture"] == {"prepared_dir": str(tmp_path / "native-input"), "prepared_uid": 1000,
                                             "prepared_sha256": rp._canonical_sha(_native(tmp_path)["manifest"])}
    # The product executors accept these settings and the real values before any target I/O.
    assert matrix.validate(pack.checks["REQ-09"], inputs["values"]["REQ-09"], req09)
    fields, _ = reused_matrix.validate(pack.checks["REQ-08"], inputs["values"]["REQ-08"], req08)
    assert fields == chain["REQ-08"]["reused_token_fields"]
    (model / "config.json").write_bytes(json.dumps({"EXAMPLE": True}).encode())
    config = (model / "config.json").read_bytes()
    with pytest.raises(ValueError, match="REQUALIFY_PROJECTION_VOCAB_UNAVAILABLE"):
        rp.projection_inputs(pack, model, target_path=tmp_path / "target.json", native=_native(tmp_path), uid=1000)


# ------------------------------------------------------------------ the product tap


def test_tap_returns_the_product_objects_unchanged_and_restores_the_globals(monkeypatch):
    result, field_result = object(), object()
    monkeypatch.setattr(matrix, "source_facts", lambda *args: result)
    monkeypatch.setattr(reused_matrix, "facts", lambda *args: field_result)
    before = (matrix.source_facts, reused_matrix.facts, link.Capture.__init__)
    with rp.ProductTap() as tap:
        assert matrix.source_facts("ctx", "draft", "capture", "fixture") is result
        assert reused_matrix.facts("child", "draft") is field_result
        assert matrix.source_facts is not before[0]
    assert (matrix.source_facts, reused_matrix.facts, link.Capture.__init__) == before
    assert tap.rejection == [{"ctx": "ctx", "draft": "draft", "capture": "capture", "fixture": "fixture", "result": result}]
    assert tap.reused == [{"child": "child", "draft": "draft", "result": field_result}]
    with pytest.raises(RuntimeError):
        with rp.ProductTap():
            raise RuntimeError("EXAMPLE")
    assert (matrix.source_facts, reused_matrix.facts, link.Capture.__init__) == before


def _inputs(tmp_path):
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"EXAMPLE": True}))
    values, source = campaign_config.enterprise_policy_values(load_pack(PACK), ("REQ-08", "REQ-09"))
    pack = load_pack(PACK)
    return {"values": {"REQ-09": values["REQ-09"], "REQ-08": values["REQ-08"]}, "policy_source_sha256": source,
            "checks": {"REQ-09": pack.checks["REQ-09"], "REQ-08": pack.checks["REQ-08"]},
            "settings": {"REQ-09": {"target": str(target), "vocab_source": "EXAMPLE"},
                         "REQ-08": {"target": str(target), "vocab_source": "EXAMPLE"}}}


def test_run_products_records_a_failed_product_and_an_incomplete_tap(tmp_path):
    class Executor:
        def __init__(self, cfg, *, expected_target_sha256=None):
            self.cfg, self.version = cfg, "EXAMPLE"

        def run(self, check, env, values, adapter, workdir):
            if check.id == "REQ-09":
                raise ValueError("EXAMPLE_PRODUCT_REFUSED")
            return SimpleNamespace(artifacts=[], observations={}, cleanup_errors=[])  # No per-field facts at all.

    products = rp.run_products(_inputs(tmp_path), "EXAMPLE-env", tmp_path / "work", adapter="EXAMPLE-adapter",
                               executor_class=Executor)
    assert products["native_input_rejection"]["codes"] == [
        "REQUALIFY_PROJECTION_PRODUCT_FAILED:native_input_rejection:EXAMPLE_PRODUCT_REFUSED"]
    assert products["reused_input"]["codes"] == [rp.TAP_INCOMPLETE + ":reused_input"]
    assert rp.served(products) == 0 and rp.served(None) == 0


# ------------------------------------------------------------------ controls on the EXAMPLE capture


def _planned():
    return ["POST /v1/completions|token_ids|token_id", "POST /v1/completions|token_ids|length"]


def test_rejection_record_and_site_controls_discriminate_on_the_example_capture(current):
    if current is None:
        return
    review, selected = original_facts(current)

    def facts_fn(value):
        return original.project(value, selected)

    reviews = {"POST /v1/completions|token_ids": review}
    rows = rp.rejection_tampered_cases(reviews, selected, _planned(), facts_fn=facts_fn, project_fn=original.project)
    assert [row["case_id"] for row in rows] == _planned()
    assert all(row["intact_observed"] is True and row["record_source_flip_observed"] is False
               and row["record_body_flip_observed"] is False and row["spec_flip_observed"] is False for row in rows)
    missing = rp.rejection_missing_cases(reviews, selected, _planned(), facts_fn=facts_fn)
    assert all(row["intact_verified"] is True and set(row["damages"]) == set(tool.REJECTION_DAMAGES)
               and all(value is False for value in row["damages"].values()) for row in missing), missing
    # Discriminating only: an intact review that does not verify can never make the control pass.
    broken = {"POST /v1/completions|token_ids": {**deepcopy(review), "gaps": ["EXAMPLE_GAP"]}}
    rows = rp.rejection_tampered_cases(broken, selected, _planned(), facts_fn=facts_fn, project_fn=original.project)
    assert all(row["intact_observed"] is False for row in rows)
    missing = rp.rejection_missing_cases(broken, selected, _planned(), facts_fn=facts_fn)
    assert all(row["intact_verified"] is False for row in missing)
    # A pair-case without a review is never a pass.
    rows = rp.rejection_tampered_cases({}, selected, _planned(), facts_fn=facts_fn, project_fn=original.project)
    assert all(row["intact_observed"] is False and row["spec_flip_observed"] is None for row in rows)


def _fixture():
    control = {"model": "EXAMPLE-model", "prompt": [0], "max_tokens": 1}
    return {"endpoint": "POST /v1/completions", "path": "/v1/completions", "format": "token_ids", "control": control,
            "cases": {"token_id": {**control, "prompt": [100]}, "length": {**control, "prompt": [0] * 9}}}


def test_dropping_the_raise_snapshot_gaps_the_review_and_the_product_links(current, tmp_path):
    if current is None:
        return
    ctx, draft, _, capture, _ = current
    review, selected = original_facts(current)
    fixture = _fixture()
    intact = matrix.source_facts(ctx, draft, capture, fixture)
    assert intact["current_fixture_links_verified"] is True
    tap = {"ctx": ctx, "draft": draft, "capture": capture, "fixture": fixture, "result": intact}

    def facts_fn(value):
        return original.project(value, selected)

    for index, case_id in enumerate(_planned()):
        row = rp.rejection_file_case(tap, case_id, selected["cases"][case_id.rpartition("|")[2]], tmp_path / str(index),
                                     facts_fn=facts_fn)
        assert type(row["dropped"]) is str and row["added_gaps"], row
        assert "NATIVE_REJECTION_CAPTURE_INCOMPLETE" in row["projection_codes"]
        assert row["intact_links"] is True and row["damaged_links"] is False
    # The originals the product reviewed stay unchanged.
    assert native_input.verify_capture(capture.prepared, ctx.workdir / "native-input-originals", requests=capture.requests,
                                       expected_uid=capture.prepared_uid) == review


def test_reused_source_controls_discriminate_on_the_example_pipeline(current):
    if current is None:
        return
    review, requests = example_pipeline_review(current)
    selected = original.profile("vllm", "0.30.0", review["image"])
    points = rp.reused_points(selected)
    assert set(points) == set(tool.REUSED_SOURCE_FACTS)

    def project_fn(value, wanted):
        return reused_projection.project(engine="vllm", version="0.30.0", image=value["image"], review=value, requests=wanted)

    assert project_fn(review, requests)["complete"] is True
    removed, flipped = rp.reused_source_damage(review, requests, project_fn, points)
    assert set(removed) == set(tool.REUSED_REMOVED_FACTS) and not any(removed.values())
    assert set(flipped) == set(tool.REUSED_SOURCE_FACTS) and all(value is False for value in flipped.values())


def test_same_fixture_ambiguity_sets_the_fixture_identity_to_the_normal_response():
    records = [{"label": label, "response_tokens_hmac_sha256": "n" * 64 if label != "challenge-0" else "c" * 64,
                "fixture_tokens_hmac_sha256": "f" * 64} for label in ("before", "challenge-0", "after-0")]
    child = SimpleNamespace(current=SimpleNamespace(policy_values={"reused_token_field": "prompt_token_ids"}),
                            response_identity=SimpleNamespace(records=records))
    seen = []

    def facts_fn(value, draft):
        # EXAMPLE stand-in with the product rule for this one fact (`control_fixture_distinct`).
        rows = value.response_identity.records
        seen.append([row["fixture_tokens_hmac_sha256"] for row in rows])
        distinct = rows[0]["response_tokens_hmac_sha256"] != rows[1]["fixture_tokens_hmac_sha256"]
        return {"control_fixture_distinct": distinct, "state": "accepted_unverified",
                "diagnostic_codes": [] if distinct else ["REUSED_FIXTURE_EQUALS_OR_LACKS_NORMAL_IDENTITY"]}

    row = rp.reused_ambiguity({"child": child, "draft": "EXAMPLE"}, facts_fn)
    assert row == {"field": "prompt_token_ids", "intact_distinct": True, "modified_distinct": False,
                   "modified_codes": ["REUSED_FIXTURE_EQUALS_OR_LACKS_NORMAL_IDENTITY"], "modified_state": "accepted_unverified"}
    assert seen == [["f" * 64] * 3, ["n" * 64] * 3] and records[0]["fixture_tokens_hmac_sha256"] == "f" * 64


# ------------------------------------------------------------------ bundles and the review


def _window(values, window=None):
    """EXAMPLE window facts of a projection boot (the policy window unless `window` is given)."""
    window = tool.projection_window(values) if window is None else window
    log = f"INFO EXAMPLE config: max_seq_len={window}, enforce_eager=False\n"
    return rp.engine_window({"max_model_len": window, "argv": ["/models", "--max-model-len", str(window)]}, log,
                            run="EXAMPLE-root-baseline-projection")


def _bundle(tmp_path, *, runtime="cpython-3.12.3", version="0.30.0", window=None, name="bundle"):
    image = json.loads(original.PROFILES.read_bytes())["profiles"][0]["image"]
    inputs = _inputs(tmp_path)
    kind = "native_input_rejection"
    run = {"schema": tool.PROJECTION_RUN_SCHEMA, "kind": kind, "check": "REQ-09", "values": inputs["values"]["REQ-09"],
           "policy_source_sha256": inputs["policy_source_sha256"], "error": None, "pairs": [], "observations": {}}
    if window == "ints-only":
        # Hand-filled window ints without the engine startup line evidence (review finding 2026-12-08).
        run["engine_window"] = dict.fromkeys(tool.PROJECTION_WINDOW_KEYS, tool.projection_window(inputs["values"]["REQ-09"]))
    elif window != "omit":
        run["engine_window"] = _window(inputs["values"]["REQ-09"], window)
    spec = tool.PROJECTIONS[kind]
    # EXAMPLE booleans only: every stored `passed` says True, no fact backs any of them.
    positive = {name: {"passed": True, "facts": {"EXAMPLE": True}, "codes": []} for name in spec["cases"]}
    negative = {name: {"passed": True, "facts": {}, "codes": []} for name in spec["controls"]}
    return rp.write_projection_bundle(tmp_path / name, kind=kind, engine="vllm", version=version, image=image,
                                      host_runtime=runtime, policy_source_sha256=inputs["policy_source_sha256"],
                                      positive=positive, negative=negative,
                                      extra={tool.PROJECTION_RUN_FILE: run, tool.PROJECTION_IDENTITIES_FILE: {},
                                             tool.PROJECTION_ARTIFACTS_FILE: {}})


def test_written_bundle_has_exactly_the_review_keys_and_stored_booleans_back_no_flag(tmp_path):
    bundle = _bundle(tmp_path)
    document = json.loads((bundle / rq.BUNDLE_FILE).read_bytes())
    assert set(document) == tool._PROJECTION_BUNDLE_KEYS and document["measurement"] is False
    assert document["producer"] == rejection.producer() and document["native_capture_dependency"] == native_input.producer()
    assert rq.owned_files(bundle) == []
    _, summary = tool.review_projection(bundle)
    with pytest.raises(tool.QualificationRefused) as error:
        tool.native_input_rejection_candidate(bundle, summary)
    unbacked = {code.rpartition(":")[2] for code in error.value.codes}
    assert unbacked == set(tool.PROJECTIONS["native_input_rejection"]["cases"].values()) | set(
        tool.PROJECTIONS["native_input_rejection"]["controls"].values())
    assert rp.review_codes(bundle) == error.value.codes
    with pytest.raises(ValueError, match="REQUALIFY_BUNDLE_EXISTS"):
        _bundle(tmp_path)


def test_a_bundle_of_another_node_interpreter_is_refused(tmp_path):
    bundle = _bundle(tmp_path, runtime="cpython-3.12.99")
    assert "QUALIFICATION_PROJECTION_HOST_RUNTIME_MISMATCH" in rp.review_codes(bundle)


def test_qualify_projections_writes_refused_bundles_for_a_failed_product_run(tmp_path):
    inputs = _inputs(tmp_path)
    image = json.loads(original.PROFILES.read_bytes())["profiles"][0]["image"]
    products = {kind: {"kind": kind, "check": rp.CHECKS[kind], "draft": None, "executor": None, "taps": [], "served": 0,
                       "codes": [f"REQUALIFY_PROJECTION_PRODUCT_FAILED:{kind}:EXAMPLE"], "adapter": None, "env": None}
                for kind in rp.KINDS}
    for kind in rp.KINDS:
        inputs["settings"][rp.CHECKS[kind]]["vocab_source"] = "EXAMPLE"
    summary = rp.qualify_projections(tmp_path / "projections", products, inputs, engine="vllm", version="0.30.0",
                                     image=image, runtime="cpython-3.12.3", review=rp.review_codes)
    for kind in rp.KINDS:
        row = summary[kind]
        assert row["bundle"] == kind and not any(row["positive"].values()) and not any(row["negative"].values())
        assert not any(row["flags"].values()) and row["review_codes"]
        run = json.loads((tmp_path / "projections" / kind / tool.PROJECTION_RUN_FILE).read_bytes())
        assert run["error"] == f"REQUALIFY_PROJECTION_PRODUCT_FAILED:{kind}:EXAMPLE" and run["draft"] is None
    assert not (tmp_path / "projections" / "scratch").exists()


# ------------------------------------------------------------------ the projection boot window (2026-12-08 (A))


def test_projection_window_is_the_policy_input_limit_plus_the_one_output_token():
    pack = load_pack(PACK)
    values, source = campaign_config.enterprise_policy_values(pack, ("REQ-09",))
    window, window_source = rp.projection_window(pack)
    # Derived from the chain value, never a literal: the product fixtures request `max_tokens` 1.
    assert window == values["REQ-09"]["max_input_tokens"] + tool.PROJECTION_OUTPUT_TOKENS and window_source == source
    assert 2 <= window < stock_capture.APPROVED_MAX_MODEL_LEN
    assert tool.projection_window({"max_input_tokens": 0}) is None and tool.projection_window({}) is None
    assert tool.projection_window({"max_input_tokens": True}) is None and tool.projection_window(None) is None


def test_projection_window_refuses_a_policy_without_an_input_limit(monkeypatch):
    real = campaign_config.enterprise_policy_values

    def without(pack, checks):
        values, source = real(pack, checks)
        return {**values, "REQ-09": {key: value for key, value in values["REQ-09"].items()
                                     if key != "max_input_tokens"}}, source

    monkeypatch.setattr(campaign_config, "enterprise_policy_values", without)
    with pytest.raises(ValueError, match="^REQUALIFY_PROJECTION_WINDOW_UNAVAILABLE$"):
        rp.projection_window(load_pack(PACK))


def test_engine_window_reads_the_engine_config_line_and_the_captured_launch():
    launch = {"max_model_len": 128, "argv": ["/models", "--max-model-len", "128", "--enable-log-requests"]}
    log = ("INFO Initializing a V1 LLM engine with config: model='/models', max_seq_len=128, download_dir=None\n"
           "INFO EngineCore max_seq_len=128, again\nINFO max_seq_len_to_capture=8192\n")
    facts = rp.engine_window(launch, log)
    assert facts["engine_max_model_len"] == facts["launch_max_model_len"] == facts["launch_argv_max_model_len"] == 128
    assert facts["engine_log_values"] == [128]
    # Two distinct logged values, no logged value, or an ambiguous argv leave the fact None.
    assert rp.engine_window(launch, log + "max_seq_len=4096,\n")["engine_max_model_len"] is None
    assert rp.engine_window(launch, "INFO nothing\n")["engine_max_model_len"] is None
    assert rp.engine_window(launch, None)["engine_log_values"] == []
    twice = {**launch, "argv": launch["argv"] + ["--max-model-len", "128"]}
    assert rp.engine_window(twice, log)["launch_argv_max_model_len"] is None
    assert rp.engine_window({"max_model_len": "128", "argv": "x"}, log)["launch_max_model_len"] is None
    assert set(tool.PROJECTION_WINDOW_KEYS) <= set(facts)
    # The evidence the review re-checks: the matched startup lines verbatim with their digests, the whole log
    # digest and the boot's run namespace (none without a run).
    lines = log.splitlines()[:2]
    assert facts["engine_log_window_lines"] == lines
    assert facts["engine_log_window_lines_sha256"] == [hashlib.sha256(line.encode()).hexdigest() for line in lines]
    assert facts["engine_log_sha256"] == hashlib.sha256(log.encode()).hexdigest() and facts["projection_run"] is None
    assert rp.engine_window(launch, None)["engine_log_sha256"] is None
    bound = rp.engine_window(launch, log, run="EXAMPLE-root-baseline-projection")
    assert bound["projection_run"] == "EXAMPLE-root-baseline-projection"
    assert tool.window_bound({"engine_window": bound}, {"max_input_tokens": 127}) is True
    assert tool.window_bound({"engine_window": facts}, {"max_input_tokens": 127}) is False
    # More matched lines than the limit keep no line (the review then refuses the window).
    many = "".join(f"INFO step {index} max_seq_len=128\n" for index in range(tool.ENGINE_WINDOW_LINE_LIMIT + 1))
    crowded = rp.engine_window(launch, many, run="EXAMPLE-root-baseline-projection")
    assert crowded["engine_log_window_lines"] == [] and crowded["engine_max_model_len"] == 128
    assert tool.window_bound({"engine_window": crowded}, {"max_input_tokens": 127}) is False
    # A line or digest edited after the boot is refused.
    edited = {**bound, "engine_log_window_lines": [lines[0].replace("/models", "/other"), lines[1]]}
    assert tool.window_bound({"engine_window": edited}, {"max_input_tokens": 127}) is False


def test_product_run_carries_the_boot_window_facts(tmp_path):
    inputs = _inputs(tmp_path)
    facts = _window(inputs["values"]["REQ-09"])
    row = {"kind": "native_input_rejection", "check": "REQ-09", "draft": None, "executor": None, "taps": [], "served": 0,
           "codes": [], "adapter": None, "env": None}
    run = rp.product_run("native_input_rejection", row, inputs, engine_window=facts)
    assert run["engine_window"] == facts and run["engine_window"] is not facts
    assert tool.window_bound(run, inputs["values"]["REQ-09"]) is True
    assert rp.product_run("native_input_rejection", row, inputs)["engine_window"] is None


@pytest.mark.parametrize("window", [stock_capture.APPROVED_MAX_MODEL_LEN, "missing", "policy-minus-one", "ints-only"])
def test_a_rejection_bundle_of_another_boot_window_is_refused_by_the_review(tmp_path, window):
    values = _inputs(tmp_path)["values"]["REQ-09"]
    if window == "missing":
        bundle = _bundle(tmp_path, window="omit", name="missing")
    elif window == "ints-only":
        bundle = _bundle(tmp_path, window="ints-only", name="ints")
    else:
        other = window if type(window) is int else tool.projection_window(values) - 1
        bundle = _bundle(tmp_path, window=other, name="other")
    assert "QUALIFICATION_PROJECTION_ENGINE_WINDOW_UNBOUND" in rp.review_codes(bundle)
    # The policy window bundle passes the window rule (its flags stay unbacked: no product facts here).
    bound = _bundle(tmp_path, name="bound")
    assert "QUALIFICATION_PROJECTION_ENGINE_WINDOW_UNBOUND" not in rp.review_codes(bound)
