"""Producer re-qualification run parts and the `--requalify` front step (no cluster, no GPU).

The positive cases and the negative controls run the product consumers on synthetic rows shaped
like the callback journals; the front step runs with kubectl, GPU and model custody replaced.
Nothing here is a qualification: it only fixes how a real run's records become bundles.
"""
from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

import campaign_update as front
import requal_run as rq
import stock_capture as stock
from guard.adapters import vllm_consumption_callback as consumption
from guard.adapters import vllm_native_input_profiles as native_profiles
from guard.adapters import vllm_sampling_limits_callback as limits_callback
from guard.adapters import vllm_v1_kernel_graph_callback as v1
from guard.collectors import engine_callbacks, sensor_chain
from guard.executors import sampling_limits_join as join
from guard.executors import stock_producer_registration as registry
from tools import producer_requalification as tool

SECRET = bytes(range(32))
IMAGE = "docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b"
LOG = "config: compilation_config={'level': 3, 'cudagraph_mode': <CUDAGraphMode.FULL_AND_PIECEWISE: (2, 1)>}"


# ------------------------------------------------------------------ fixed cases and send plan


def test_fixed_cases_are_unique_token_prompts_the_join_and_the_callback_session_accept(tmp_path):
    fixed = rq.cases()
    assert fixed == rq.cases()  # Identical bytes on both versions.
    digests = join.validate_cases(fixed["sampling"], SECRET)
    assert set(digests) == {row[0] for row in rq.SAMPLING_PLAN}
    assert {case["role"] for case in fixed["sampling"]} == join.ROLES
    # No stop option among the cases: those would leave `stop_decision_unobserved`.
    assert not {case["option"] for case in fixed["sampling"]} & join.STOP_OPTIONS
    assert all(rq.TOKEN_FLOOR <= t < rq.TOKEN_FLOOR + rq.TOKEN_SPAN
               for case in (*fixed["sampling"], *fixed["graph"]) for t in case["prompt_token_ids"])
    manifest = engine_callbacks.prepare_assets(tmp_path / "callbacks", **rq.CALLBACK_FLAGS,
                                               v1_kernel_graph_prompts=rq.graph_prompts())
    assert manifest["sampling_limits"] is True and manifest["v1_kernel_graph"] is True
    assert manifest["runner_consumption"] is True and engine_callbacks.load_prepared(tmp_path / "callbacks") == manifest


def test_send_plan_groups_cases_and_outcomes_must_be_exactly_the_plan():
    fixed = rq.cases()
    plan = rq.send_plan(fixed, "test-model", "requalify-x-baseline")
    assert [sorted(item["case_id"] for item in group) for group in plan][3] == [
        "sl-concurrent", "sl-out-temperature", "sl-out-top-p"]
    assert len(plan) == 8 and all(item["body"]["model"] == "test-model" for group in plan for item in group)
    first = plan[0][0]
    assert first["request_id"] == "byul-rq-requalify-x-baseline-sl-before" and first["body"]["prompt"] == \
        fixed["sampling"][0]["prompt_token_ids"]
    outcomes = {item["case_id"]: {"sent": True, "status": 200} for group in plan for item in group}
    assert rq.validate_outcomes(outcomes, plan) is outcomes
    for broken in ({**outcomes, "extra": {"sent": True, "status": 200}},
                   {**outcomes, "sl-before": {"sent": True, "status": None}},
                   {**outcomes, "sl-before": {"sent": False, "status": 200}}):
        with pytest.raises(ValueError, match="OUTCOMES_INVALID"):
            rq.validate_outcomes(broken, plan)
    with pytest.raises(ValueError, match="SERVED_MODEL"):
        rq.send_plan(fixed, "", "x")
    # The probe program keeps statuses and counts only.
    assert "X-Request-Id" in rq.SEND_PROGRAM and "choices" in rq.SEND_PROGRAM and "text" not in rq.SEND_PROGRAM


# ------------------------------------------------------------------ chain checks


def test_ownership_must_equal_the_approved_table_before_any_boot():
    table = {"composed": ["vllm.v1.engine.input_processor"],
             "stacked": {"vllm.v1.worker.gpu_model_runner": ["GPUModelRunner._model_forward", "GPUModelRunner._update_states"]},
             "callback_owned": ["vllm.v1.executor.multiproc_executor"],
             "stack_refused": {"vllm.v1.executor.multiproc_executor": ["WorkerProc.x"]}}
    chain = {"import_ownership": table, "sitecustomize_sha256": "a" * 64, "parts": [{"name": "lifecycle"}]}
    # The literal table is copied from a reviewed host-computed chain-ownership.json, never hand-written.
    assert rq.ownership_check("0.31.0", chain, {})["codes"] == ["REQUALIFY_CHAIN_OWNERSHIP_UNAPPROVED"]
    # The reviewed table (copied from requalify-2760c67eb480): the same for both releases, nothing refused,
    # and a different chain is a change, never silently accepted.
    real = rq.APPROVED_CHAIN_OWNERSHIP
    assert set(real) == {"0.30.0", "0.31.0"} and real["0.30.0"] == real["0.31.0"]
    assert real["0.31.0"]["native_refused"] == {} and real["0.31.0"]["stack_refused"] == {}
    assert rq.ownership_check("0.31.0", chain)["codes"] == ["REQUALIFY_CHAIN_OWNERSHIP_CHANGED"]
    assert rq.ownership_check("0.32.0", chain)["codes"] == ["REQUALIFY_CHAIN_OWNERSHIP_UNAPPROVED"]
    assert rq.ownership_check("0.31.0", chain, {"0.31.0": deepcopy(table)})["codes"] == []
    reordered = deepcopy(table)
    reordered["stacked"]["vllm.v1.worker.gpu_model_runner"].reverse()
    assert rq.ownership_check("0.31.0", chain, {"0.31.0": reordered})["codes"] == []
    changed = {"0.31.0": {**deepcopy(table), "composed": []}}
    assert rq.ownership_check("0.31.0", chain, changed)["codes"] == ["REQUALIFY_CHAIN_OWNERSHIP_CHANGED"]
    # A stacked point added or removed is a change even when the module list is the same.
    fewer = deepcopy(table)
    fewer["stacked"]["vllm.v1.worker.gpu_model_runner"] = ["GPUModelRunner._model_forward"]
    assert rq.ownership_check("0.31.0", chain, {"0.31.0": fewer})["codes"] == ["REQUALIFY_CHAIN_OWNERSHIP_CHANGED"]
    assert rq.ownership_check("0.31.0", {"parts": []}, {"0.31.0": table})["codes"] == ["REQUALIFY_CHAIN_NOT_COMPOSED"]


def test_requalify_settings_stack_the_model_runner_functions_both_sensors_wrap():
    # 2026-12-04 "함수 단위로 겹쳐 감싸기": the runner stays with both parts; the two shared
    # functions carry both wrappers (callback innermost) instead of moving to the callback part.
    table = sensor_chain.ownership(dict(rq.CALLBACK_FLAGS))
    assert table["stacked"]["vllm.v1.worker.gpu_model_runner"] == [
        "GPUModelRunner._model_forward", "GPUModelRunner._update_states"]
    assert "vllm.v1.worker.gpu_model_runner" not in table["callback_owned"]
    assert "vllm.v1.engine.input_processor" in table["composed"]


def _module(name, verified=True):
    return {"event": "MODULE", "payload": {"module": name, "verified": verified}}


def _selection(phase):
    return {"event": "SELECTION", "payload": {"point": rq.SELECTION_POINT, "phase": phase,
                                              "metadata": {"request_selection": {}}}}


OWNERSHIP = {"composed": ["m.composed"], "callback_owned": ["m.owned"]}
CLAIMED = frozenset({"m.composed", "m.owned", "m.kept", "m.stacked"})
# The native-input profile rows and their table under the re-qualification settings: runner consumption and
# the native part share InputProcessor points, stacked per function (callback innermost, native outermost).
NATIVE_PROFILE_IMAGE = json.loads(native_profiles.PROFILES.read_bytes())["profiles"][0]["image"]
NATIVE_STACKED = {"vllm.v1.engine.input_processor": ["InputProcessor._validate_model_input",
                                                     "InputProcessor.process_inputs"]}


@pytest.mark.parametrize("row", [0, 1])
def test_requalify_settings_stack_the_native_input_processor_and_compose_the_completion_handler(row):
    image = json.loads(native_profiles.PROFILES.read_bytes())["profiles"][row]["image"]
    native = native_profiles.select(image, runtime=sensor_chain.NATIVE_RUNTIME)
    assert sensor_chain.native_ownership(native, dict(rq.CALLBACK_FLAGS)) == {
        "native_composed": ["vllm.entrypoints.openai.completion.serving"], "native_stacked": NATIVE_STACKED,
        "native_refused": {}}


def _callback(point, phase, before=True, after=True):
    return {"point": point, "phase": phase, "entry_qualified_before": before,
            **({} if phase == "CALL" else {"entry_qualified_after": after})}


def test_chain_checks_need_qualified_callback_rows_of_every_native_stacked_point():
    rows = [_module("m.composed"), _module("m.kept"), _selection("CALL"), _selection("RETURN")]
    outcomes = {"a": {"sent": True, "status": 200}}
    table = {**OWNERSHIP, "native_stacked": {"m.input": ["C.g", "C.f"]}}
    good = [_callback(point, phase) for point in ("C.f", "C.g") for phase in ("CALL", "RETURN")]
    checks = rq.chain_checks("0.30.0", table, rows, good, "", outcomes, claimed=CLAIMED)
    assert checks["passed"] is True and checks["native_stacked"] == {"m.input": ["C.f", "C.g"]}
    # No rows of a stacked point, or an unqualified row (a refused outer declaration): the run fails.
    missing = rq.chain_checks("0.30.0", table, rows, good[:2], "", outcomes, claimed=CLAIMED)
    assert missing["codes"] == ["REQUALIFY_NATIVE_STACKED_CALLBACK_ROWS_MISSING:m.input:C.g"]
    unqualified = rq.chain_checks("0.30.0", table, rows, [*good, _callback("C.g", "RETURN", True, False)], "",
                                  outcomes, claimed=CLAIMED)
    assert unqualified["codes"] == ["REQUALIFY_NATIVE_STACKED_CALLBACK_UNQUALIFIED:m.input:C.g"]


def test_chain_checks_refuse_a_native_module_the_native_part_loses():
    rows = [_module("m.composed"), _module("m.kept"), _selection("CALL"), _selection("RETURN")]
    outcomes = {"a": {"sent": True, "status": 200}}
    table = {**OWNERSHIP, "native_composed": ["m.native"], "native_refused": {"m.shared": ["C.g", "C.f"]}}
    checks = rq.chain_checks("0.30.0", table, rows, [], "", outcomes, claimed=CLAIMED)
    assert checks["passed"] is False
    assert checks["codes"] == ["REQUALIFY_NATIVE_REFUSED:m.shared:C.f", "REQUALIFY_NATIVE_REFUSED:m.shared:C.g"]
    assert checks["native_composed"] == ["m.native"] and checks["native_refused"] == {"m.shared": ["C.f", "C.g"]}
    # Composed native modules alone add no code; a table without native keys is unchanged.
    assert rq.chain_checks("0.30.0", {**OWNERSHIP, "native_composed": ["m.native"], "native_refused": {}}, rows, [],
                           "", outcomes, claimed=CLAIMED)["passed"] is True
    plain = rq.chain_checks("0.30.0", OWNERSHIP, rows, [], "", outcomes, claimed=CLAIMED)
    assert plain["passed"] is True and plain["native_composed"] == [] and plain["native_refused"] == {}
    # The chain's own stderr codes for the native part are chain failures.
    log = "GUARD_SENSOR_CHAIN_NATIVE_INPUT_UNAVAILABLE GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE"
    stderr = rq.chain_checks("0.30.0", OWNERSHIP, rows, [], log, outcomes, claimed=CLAIMED)
    assert stderr["codes"] == ["REQUALIFY_CHAIN_STDERR:GUARD_SENSOR_CHAIN_NATIVE_INPUT_UNAVAILABLE",
                               "REQUALIFY_CHAIN_STDERR:GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE"]


def test_chain_checks_read_module_selection_gap_and_stderr_facts():
    rows = [_module("m.composed"), _module("m.kept"), _selection("CALL"), _selection("RETURN")]
    outcomes = {"a": {"sent": True, "status": 200}, "b": {"sent": True, "status": 400}}
    good = rq.chain_checks("0.31.0", OWNERSHIP, rows, [], "", outcomes, claimed=CLAIMED)
    assert good["passed"] is True and good["codes"] == [] and good["served_requests"] == 1
    bad_rows = [_module("m.owned"), _module("m.kept", False), _selection("CALL")]
    events = [{"phase": "GAP", "code": "SAMPLING_LIMITS_ENTRY_SHAPE_UNAVAILABLE"}, {"phase": "GAP", "code": "OLD"}]
    bad = rq.chain_checks("0.31.0", OWNERSHIP, bad_rows, events, "x GUARD_SENSOR_CHAIN_COMPOSE_UNAVAILABLE y",
                          outcomes, claimed=CLAIMED, baseline={"OLD"})
    unread = rq.chain_checks("0.31.0", OWNERSHIP, rows, [], None, outcomes, claimed=CLAIMED)
    assert unread["passed"] is False and unread["codes"] == ["REQUALIFY_ENGINE_LOG_UNAVAILABLE"]
    assert bad["passed"] is False
    assert set(bad["codes"]) == {"REQUALIFY_CALLBACK_OWNED_MODULE_HAS_LIFECYCLE_ROW:m.owned",
                                 "REQUALIFY_LIFECYCLE_MODULE_UNVERIFIED:m.kept",
                                 "REQUALIFY_COMPOSED_MODULE_UNVERIFIED:m.composed",
                                 "REQUALIFY_SELECTION_ROWS_MISMATCH",
                                 "REQUALIFY_CALLBACK_GAP_NEW:SAMPLING_LIMITS_ENTRY_SHAPE_UNAVAILABLE",
                                 "REQUALIFY_CHAIN_STDERR:GUARD_SENSOR_CHAIN_COMPOSE_UNAVAILABLE"}


def _native(point):
    return {"event": "NATIVE", "payload": {"point": point, "phase": "CALL"}}


def _callback(point, phase="CALL", before=True, after=None):
    row = {"point": point, "phase": phase, "entry_qualified_before": before}
    if after is not None:
        row["entry_qualified_after"] = after
    return row


def test_chain_checks_require_both_sensors_rows_on_every_stacked_point():
    stacked = {**OWNERSHIP, "stacked": {"m.stacked": ["C.f", "C.g"]}}
    base = [_module("m.composed"), _module("m.stacked"), _selection("CALL"), _selection("RETURN")]
    outcomes = {"a": {"sent": True, "status": 200}}
    rows = base + [_native("C.f"), _native("C.g")]
    events = [_callback("C.f"), _callback("C.f", "RETURN", after=True), _callback("C.g")]
    good = rq.chain_checks("0.31.0", stacked, rows, events, "", outcomes, claimed=CLAIMED)
    assert good["passed"] is True and good["stacked"] == {"m.stacked": ["C.f", "C.g"]}
    # Lifecycle rows missing on one point, callback rows missing on the other.
    one_each = rq.chain_checks("0.31.0", stacked, base + [_native("C.f")], [_callback("C.f")], "", outcomes,
                               claimed=CLAIMED)
    assert set(one_each["codes"]) == {"REQUALIFY_STACKED_LIFECYCLE_ROWS_MISSING:m.stacked:C.g",
                                      "REQUALIFY_STACKED_CALLBACK_ROWS_MISSING:m.stacked:C.g"}
    # An outer wrapper the callback did not accept: its rows are unqualified.
    replaced = rq.chain_checks("0.31.0", stacked, rows, events + [_callback("C.g", "RETURN", after=False)], "",
                               outcomes, claimed=CLAIMED)
    assert replaced["codes"] == ["REQUALIFY_STACKED_CALLBACK_UNQUALIFIED:m.stacked:C.g"]
    refused = rq.chain_checks("0.31.0", stacked, [r for r in rows if r != _module("m.stacked")]
                              + [_module("m.stacked", False)], events, "", outcomes, claimed=CLAIMED)
    assert "REQUALIFY_STACKED_MODULE_UNVERIFIED:m.stacked" in refused["codes"]


def _forward(call, **fields):
    return {"schema": v1.SCHEMA, "point": v1.FORWARD, "process_sha256": "w", "call_sha256": call, "phase": "CALL",
            "entry_qualified_before": True, "fields": fields}


def test_cudagraph_mode_comes_from_the_engine_config_and_must_cover_the_forwards():
    assert rq.cudagraph_mode(LOG, [_forward("f", cudagraph_mode="PIECEWISE")]) == ("FULL_AND_PIECEWISE", [])
    assert rq.cudagraph_mode("no config", []) == (None, ["REQUALIFY_CUDAGRAPH_MODE_UNDETERMINED"])
    log = "'cudagraph_mode': <CUDAGraphMode.FULL_DECODE_ONLY: (2, 0)>"
    assert rq.cudagraph_mode(log, [_forward("f", cudagraph_mode="PIECEWISE")]) == (
        None, ["REQUALIFY_CUDAGRAPH_MODE_OUTSIDE_DECLARED"])


# ------------------------------------------------------------------ synthetic records of one good run


def _sampling_events(fixed, *, skip=()):
    events = []
    for index, case in enumerate(fixed["sampling"]):
        if case["role"] == "out_of_bounds" or case["case_id"] in skip:
            continue
        expected = join._normalized(case["request"])
        request = f"R{index}"
        common = {"schema": limits_callback.SCHEMA, "point": limits_callback.POINT, "process_sha256": "p",
                  "call_sha256": f"c{index}"}
        events += [{**common, "phase": "CALL", "entry_qualified_before": True,
                    "fields": {"request_sha256": request,
                               "prompt_sha256": limits_callback.prompt_digest(SECRET, case["prompt_token_ids"]),
                               "limits": {"min_tokens": 0, **expected}}},
                   {**common, "phase": "RETURN", "entry_qualified_after": True, "fields": {}}]
        runner = {"schema": consumption.SCHEMA, "process_sha256": "w", "phase": "CALL", "entry_qualified_before": True}
        params = {k: v for k, v in expected.items() if k in consumption.FIELDS}
        sampled = {k: v for k, v in expected.items() if k in ("temperature_milli", "top_p_milli")}
        events += [{**runner, "point": join.RECEIVED, "call_sha256": "r" + request,
                    "fields": {"received": [{"request_sha256": request, "params": params}]}},
                   {**runner, "point": join.APPLIED, "call_sha256": "s" + request,
                    "fields": {"applied": [{"request_sha256": request, **sampled}]}}]
    return events


GOOD = {"positions_match": True, "seq_lens_match": True, "query_start_loc_match": True,
        "seq_lens_padding_zero": True, "query_start_loc_padding_ok": True, "gpu_completion": True, "capturing": False}


def _step(events, sequence, tag, mode):
    common = {"schema": v1.SCHEMA, "point": v1.PREPARE, "process_sha256": "w", "call_sha256": f"p{sequence}"}
    plan = {"tagged": True, "plan_available": True, "request_tags": [tag], "uses_mrope": True,
            "range_ok": {"positions": True, "seq_lens": True, "query_start_loc": True}}
    events += [{**common, "phase": "CALL", "entry_qualified_before": True, "fields": {"plan": plan}},
               {**common, "phase": "RETURN", "entry_qualified_after": True,
                "fields": {**GOOD, "tagged": True, "step_sequence": sequence}}]
    events.append(_forward(f"f{sequence}", tagged=True, cudagraph_mode=mode, gpu_completion=True, input_refresh=True,
                           step_sequence=sequence, capturing=False))


def _graph_events(fixed):
    # One capture-time forward (no sync), then per case a prefill step; the long prefill runs eager
    # (above the capture sizes) and its decode step replays a graph.
    events = [_forward("cap", capturing=True, gpu_completion=None)]
    for index, case in enumerate(fixed["graph"]):
        tag = limits_callback.prompt_digest(SECRET, case["prompt_token_ids"])
        long = case["case_id"] == "g-long"
        _step(events, index + 1, tag, "NONE" if long else "FULL")
        if long:
            _step(events, 100 + index, tag, "FULL")
    return events


def _outcomes(fixed):
    served = {"sent": True, "status": 200, "completion_tokens": 4, "finish_reasons": ["length"]}
    out = {case["case_id"]: ({"sent": True, "status": 400} if case["role"] == "out_of_bounds" else dict(served))
           for case in fixed["sampling"]}
    out.update({case["case_id"]: dict(served) for case in fixed["graph"]})
    return out


def test_positive_cases_of_one_good_window():
    fixed = rq.cases()
    joined = rq.sampling_join(fixed, _outcomes(fixed), _sampling_events(fixed), SECRET)
    assert joined["violations"] == [] and joined["runner_consumption_verified"] is True, joined
    assert all(rq.sampling_limits_cases(joined).values())
    assert all(rq.runner_consumption_cases(joined).values())
    events = _graph_events(fixed)
    kernel, graph = rq.v1_projections(fixed, events, SECRET, "FULL_AND_PIECEWISE")
    cases = rq.v1_cases(fixed, kernel, graph, events, "FULL_AND_PIECEWISE")
    # The graph projection never reaches full scope (replay output consumption is outside its points),
    # but every declared case of the qualification is observed.
    assert all(cases.values()), (cases, kernel, graph)
    # Without the configured mode nothing is projected.
    assert not any(rq.v1_cases(fixed, *rq.v1_projections(fixed, events, SECRET, None), events, None).values())


def test_positive_cases_fail_on_a_missing_join_or_an_accepted_challenge():
    fixed = rq.cases()
    outcomes = _outcomes(fixed)
    missing = rq.sampling_join(fixed, outcomes, _sampling_events(fixed, skip={"sl-concurrent"}), SECRET)
    assert rq.sampling_limits_cases(missing)["concurrent_and_after_normal"] is False
    assert rq.runner_consumption_cases(missing)["join_exactly_one_fingerprint"] is False
    accepted = rq.sampling_join(fixed, {**outcomes, "sl-out-top-p": {"sent": True, "status": 200}},
                                _sampling_events(fixed), SECRET)
    assert rq.sampling_limits_cases(accepted)["out_of_bounds_rejected_without_runner_row"] is False


# ------------------------------------------------------------------ negative controls


@pytest.mark.parametrize("key", registry.PRODUCER_KEYS)
def test_identity_mirror_equals_the_product_and_changes_with_one_byte(tmp_path, key):
    current = registry.current_producers((key,))[key]
    assert rq.tampered_producer(key) == current
    changed = rq.tampered_producer(key, b"changed observer\n", tmp_path)
    assert changed["source_sha256"] != current["source_sha256"] and changed["name"] == current["name"]


def test_tampered_control_on_a_real_prepared_callback_session(tmp_path):
    prepared = tmp_path / "callbacks"
    engine_callbacks.prepare_assets(prepared, **rq.CALLBACK_FLAGS, v1_kernel_graph_prompts=rq.graph_prompts())
    producers = registry.current_producers(registry.PRODUCER_KEYS)
    args = dict(producers=producers, engine="vllm", version="0.31.0", image=IMAGE, mode="FULL_AND_PIECEWISE")
    passed, facts, codes = rq.tampered_control("runner_consumption", prepared, tmp_path / "rc", **args)
    assert passed is True and codes == [] and facts["module_pin"] == "not_applicable"
    assert facts["tampered_copy_refused"] and facts["producer_changed"] and facts["tampered_unregistered"]
    # The pinned observers also need the image's module bytes; without them the control does not pass.
    passed, facts, _ = rq.tampered_control("sampling_limits", prepared, tmp_path / "sl", **args)
    assert passed is False and facts["module_pin"] == "image_source_unavailable" and facts["tampered_copy_refused"]
    import base64
    pinned = {"files": {"vllm/v1/engine/core.py": {"base64": base64.b64encode(b"not the pinned bytes").decode()}}}
    passed, facts, _ = rq.tampered_control("sampling_limits", prepared, tmp_path / "sl2", image_sources=pinned, **args)
    assert passed is False and facts["module_pin"] == {"image_bytes_pinned": False, "changed_bytes_refused": True}
    assert (prepared / "guard_engine_callbacks" / rq.CALLBACK_OBSERVERS["sampling_limits"]).read_bytes() == \
        (tmp_path / "sl" / "prepared-copy" / "guard_engine_callbacks" / rq.CALLBACK_OBSERVERS["sampling_limits"]).read_bytes()


@pytest.mark.parametrize("key", ["sampling_limits", "runner_consumption", "v1_kernel_graph"])
def test_missing_record_is_incomplete_never_a_violation(key):
    fixed = rq.cases()
    events = _sampling_events(fixed) + _graph_events(fixed)
    passed, facts = rq.missing_control(key, fixed=fixed, outcomes=_outcomes(fixed), events=events, secret=SECRET,
                                       mode="FULL_AND_PIECEWISE")
    assert passed is True and facts["removed_rows"] > 0, facts
    passed, _ = rq.missing_control(key, fixed=fixed, outcomes=_outcomes(fixed), events=[], secret=SECRET,
                                   mode="FULL_AND_PIECEWISE")
    assert passed is False  # Nothing removed proves nothing.


def test_missing_control_must_add_a_missing_item_the_intact_window_lacks():
    # The intact window is already incomplete (no runner rows): deleting the entry rows adds nothing new,
    # so the control does not pass on an already-missing record.
    fixed = rq.cases()
    entries_only = [row for row in _sampling_events(fixed) if row["schema"] == limits_callback.SCHEMA]
    passed, facts = rq.missing_control("sampling_limits", fixed=fixed, outcomes=_outcomes(fixed), events=entries_only,
                                       secret=SECRET, mode="FULL_AND_PIECEWISE")
    assert passed is False and facts["removed_rows"] > 0 and facts["added_missing"] == [], facts


# ------------------------------------------------------------------ bundles


def _pass(names, value=True):
    return {name: {"passed": value, "facts": {}, "codes": []} for name in names}


def test_bundle_has_exactly_the_review_keys_and_unwired_cases_are_refused(tmp_path):
    key = "runner_consumption"
    producers = registry.current_producers(registry.PRODUCER_KEYS)
    required = registry.REQUIRED_EVIDENCE[key]
    bundle = rq.write_bundle(tmp_path / "ok", engine="vllm", version="0.31.0", image=IMAGE, key=key,
                             producer=producers[key], scope=registry.SCOPES[key], positive=_pass(required["positive"]),
                             negative=_pass(registry.NEGATIVE_CONTROLS), basis=required["independent_basis"],
                             extra={"outcomes.json": {"a": 1}})
    document = json.loads((bundle / rq.BUNDLE_FILE).read_bytes())
    assert set(document) == tool._BUNDLE_KEYS and document["schema"] == tool.BUNDLE_SCHEMA == rq.BUNDLE_SCHEMA
    assert "outcomes.json" in document["files"] and rq.review_codes(bundle) == []
    row, _ = tool.review(bundle)
    assert row["data_origin"] == "DECLARED" and row["producer_authenticated"] is False
    case = rq._case(None)
    assert case == {"passed": False, "facts": None, "codes": [rq.NOT_WIRED]}
    assert rq._case(True, chain_ok=False)["passed"] is False
    unwired = rq.write_bundle(tmp_path / "unwired", engine="vllm", version="0.31.0", image=IMAGE, key=key,
                              producer=producers[key], scope=registry.SCOPES[key],
                              positive={**_pass(required["positive"]), "in_bounds_values_consumed": case},
                              negative=_pass(registry.NEGATIVE_CONTROLS), basis=required["independent_basis"])
    assert "QUALIFICATION_CASE_NOT_PASSED:in_bounds_values_consumed" in rq.review_codes(unwired)
    with pytest.raises(ValueError, match="RESULT_OBJECT_NAME"):
        rq.write_bundle(tmp_path / "res", engine="vllm", version="0.31.0", image=IMAGE, key=key,
                        producer=producers[key], scope=registry.SCOPES[key], positive={}, negative={}, basis=[],
                        extra={"RES-0001.json": {}})


def test_qualify_side_writes_one_bundle_per_producer_from_the_records(tmp_path):
    fixed = rq.cases()
    prepared = tmp_path / "callbacks"
    engine_callbacks.prepare_assets(prepared, **rq.CALLBACK_FLAGS, v1_kernel_graph_prompts=rq.graph_prompts())
    events = _sampling_events(fixed) + _graph_events(fixed)
    summary = rq.qualify_side(tmp_path / "producers", engine="vllm", version="0.31.0", image=IMAGE, fixed=fixed,
                              outcomes=_outcomes(fixed), events=events, secret=SECRET, mode="FULL_AND_PIECEWISE",
                              mode_codes=[], chain_ok=True, callback_prepared=prepared, tag="t", records={},
                              native=None, image_sources=None, review=rq.review_codes)
    assert summary["native_input"] == {"bundle": None, "codes": ["REQUALIFY_NATIVE_INPUT_UNAVAILABLE"]}
    assert summary["runner_consumption"]["review_codes"] == [], summary["runner_consumption"]
    # Pinned observers without the image's module bytes keep the tampered control open.
    for key in ("sampling_limits", "v1_kernel_graph"):
        assert all(summary[key]["positive"].values()), summary[key]
        assert summary[key]["negative"] == {"tampered_observer_source_refused": False, "missing_record_incomplete": True}
        assert any("NEGATIVE_CONTROL" in code for code in summary[key]["review_codes"])
    assert not (tmp_path / "producers" / "scratch").exists() and rq.owned_files(tmp_path / "producers") == []
    v1_bundle = json.loads((tmp_path / "producers" / "v1_kernel_graph" / rq.BUNDLE_FILE).read_bytes())
    assert v1_bundle["scope"] == {"runner": "v1", "cudagraph_mode": "FULL_AND_PIECEWISE"}
    failed = rq.qualify_side(tmp_path / "chain-failed", engine="vllm", version="0.31.0", image=IMAGE, fixed=fixed,
                             outcomes=_outcomes(fixed), events=events, secret=SECRET, mode="FULL_AND_PIECEWISE",
                             mode_codes=[], chain_ok=False, callback_prepared=prepared, tag="t", records={},
                             review=rq.review_codes)
    assert not any(failed["runner_consumption"]["positive"].values())
    # Statuses without reply bodies are not the outer response basis.
    bare = {case_id: {"sent": True, "status": row["status"]} for case_id, row in _outcomes(fixed).items()}
    statuses = rq.qualify_side(tmp_path / "bare", engine="vllm", version="0.31.0", image=IMAGE, fixed=fixed,
                               outcomes=bare, events=events, secret=SECRET, mode="FULL_AND_PIECEWISE", mode_codes=[],
                               chain_ok=True, callback_prepared=prepared, tag="t", records={}, review=rq.review_codes)
    assert statuses["runner_consumption"]["independent_basis"] == []
    assert "QUALIFICATION_INDEPENDENT_BASIS_MISSING" in statuses["runner_consumption"]["review_codes"]
    # A declared FULL mode whose forwards never ran FULL (a runtime downgrade) is not the actual mode.
    downgraded = [{**row, "fields": {**row["fields"], "cudagraph_mode": "PIECEWISE"}}
                  if row.get("schema") == v1.SCHEMA and row.get("point") == v1.FORWARD
                  and row["fields"].get("cudagraph_mode") == "FULL" else row for row in events]
    kernel, graph = rq.v1_projections(fixed, downgraded, SECRET, "FULL_AND_PIECEWISE")
    assert rq.v1_cases(fixed, kernel, graph, downgraded, "FULL_AND_PIECEWISE")["graph_replay_observed"] is False
    assert failed["runner_consumption"]["review_codes"]


# ------------------------------------------------------------------ the --requalify front step


@pytest.mark.parametrize("approved", [False, True])
def test_requalify_front_step_with_the_cluster_replaced(tmp_path, monkeypatch, approved):
    import os
    import uuid
    from guard.executors import sensor_overlay_target
    from tools.mvp_versions import versions

    run_root = tmp_path / "runs"
    root = run_root / "requalify-test"
    root.mkdir(parents=True)
    monkeypatch.setattr(stock, "RUN_ROOT", run_root)
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.geteuid, fake_os.chown = (lambda: 0), (lambda *args, **kwargs: None)
    monkeypatch.setattr(front, "os", fake_os)
    monkeypatch.setenv("BYUL_SESSION_DEADLINE", "2099-01-01T00:00:00Z")
    monkeypatch.setattr(front, "ROLLOUT_SECONDS", 1)
    releases = versions()
    monkeypatch.setattr(stock, "preflight", lambda reference: ({}, releases))
    monkeypatch.setattr(stock, "require_model", lambda *args: {"files": []})
    monkeypatch.setattr(stock, "verify_host", lambda *args: ("owned-context", {"GPU-1"}))
    monkeypatch.setattr(stock, "source_provenance", lambda *args: {})
    created, removed, pod_uids, sent = [], [], {}, []

    def fake_native(stock_module, folder, release):
        # The native-input part needs a profile row per image (design 0.3); the shape is enough here.
        # The chain reads the native table from the manifest image's profile row and refuses an image
        # without one, as the real `native_input.prepare` does before any boot. Both stand-in sides name
        # the 0.30.0 profile row's image, so both chains carry the same native table explicitly.
        session = "c" * 32
        assets = folder / "native-input"
        (assets / "data" / session).mkdir(parents=True)
        (assets / "sitecustomize.py").write_text("# native-input bootstrap stand-in\n")
        manifest = {"image": NATIVE_PROFILE_IMAGE, "session": session, "source_manifest_sha256": "e" * 64}
        (assets / "manifest.json").write_text(json.dumps(manifest))
        data = folder / "native-input-data"
        (data / session).mkdir(parents=True)
        return {"assets": assets, "data": data, "session": session, "manifest": manifest}

    monkeypatch.setattr(front, "prepare_native_input", fake_native)
    if approved:
        check = rq.ownership_check
        monkeypatch.setattr(rq, "ownership_check",
                            lambda version, chain, approved=None: check(version, chain, {version: chain["import_ownership"]}))
    else:
        # The unapproved path: no reviewed table at all.
        monkeypatch.setattr(rq, "APPROVED_CHAIN_OWNERSHIP", {})

    def create(kubeconfig, document):
        created.append(document)
        return {"metadata": {"uid": str(uuid.uuid4())}}

    def kube(kubeconfig, *args, **kwargs):
        if "exec" in args and rq.SEND_PROGRAM in args:
            plan = json.loads(args[args.index(rq.SEND_PROGRAM) + 2])
            sent.append(plan)
            return json.dumps({item["case_id"]: {"sent": True, "status": 400 if "-out-" in item["case_id"] else 200}
                               for group in plan for item in group}).encode()
        if "logs" in args:
            return LOG.encode()
        return b""

    monkeypatch.setattr(stock, "create", create)
    monkeypatch.setattr(stock, "kube", kube)
    monkeypatch.setattr(stock, "default_service_account", lambda *args, **kwargs: str(uuid.uuid4()))
    monkeypatch.setattr(stock, "add_network_policy", lambda *args: None)
    monkeypatch.setattr(stock, "verify_network", lambda *args, **kwargs: {"deny_all_verified": True})
    monkeypatch.setattr(stock, "owned_namespace", lambda *args, **kwargs: {"metadata": {}})

    def deployment_of(run):
        deployment, = [doc for doc in created if doc["kind"] == "Deployment" and doc["metadata"]["namespace"] == run]
        return deployment

    def read(kubeconfig, *args):
        run = args[1]
        if "-l" in args:
            spec = deepcopy(deployment_of(run)["spec"]["template"]["spec"])
            return {"items": [{"metadata": {"uid": pod_uids.setdefault(run, str(uuid.uuid4()))}, "spec": spec}]}
        if args[-1] == "pods":
            return {"items": []}
        raise ValueError("NO_CLUSTER")

    monkeypatch.setattr(stock, "read", read)

    def cleanup(kubeconfig, namespaces):
        removed.extend(namespaces)
        return {run: "owned_namespace_removed" for run in namespaces}

    monkeypatch.setattr(stock, "cleanup_namespaces", cleanup)

    def observe(kubeconfig, context, run, uid, metadata, probe_name, output, *, declared_environment=None, augment=None):
        template = deployment_of(run)["spec"]["template"]
        stock_engine = stock.strip_sensor_overlay(template, metadata["sensor_overlay"])
        env = stock.inputs.environment(metadata, inventory=stock.MODEL_INVENTORY, gpu_model="NVIDIA L4",
                                       driver="550.90.07", observed_engine_version=metadata["engine_version"],
                                       external_platform="Linux x86_64")
        env = env.model_copy(update={"runtime": env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})}).seal()
        target = {"lab": False,
                  "kubernetes": {"context": context, "run_id": run,
                                 "engine": {"pod_uid": pod_uids.setdefault(run, str(uuid.uuid4()))},
                                 "probe": {"namespace": run, "pod": probe_name, "container": "probe", "image": IMAGE}},
                  "engine": {"command": list(metadata["launch"]["command"]), "trusted_url": "http://10.0.0.1:8000"},
                  "model_mapping": {"served_model_name": "test-model"},
                  "guard_sensor_overlay": deepcopy(metadata["sensor_overlay"]["declaration"]),
                  "guard_sensor_mounts": stock.sensor_mounts_declaration(metadata["sensor_overlay"]),
                  "guard_stock_container": sensor_overlay_target.stock_container_record(stock_engine, "engine"),
                  "comparison_config": {"launch": {"argv": list(metadata["launch"]["argv"])}}}
        target_path = stock.save(output, "target.json", target)
        return ({"environment": env, "target": target, "target_path": target_path, "gpu_devices": ["GPU-1"]},
                {"owner": run}, None)

    monkeypatch.setattr(stock, "observe", observe)
    monkeypatch.setattr(front, "lifecycle_loaded", lambda state, version, **kwargs: {
        "expected_profile": front.campaign_profile(version), "files": 1, "checkpoint_seen": True, "codes": []})
    args = SimpleNamespace(root=root, kubeconfig=tmp_path / "kubeconfig", reference=tmp_path / "reference.json",
                           model_root=tmp_path / "model", requalify=True, preboot=False)
    assert front.requalify(args) is False  # No real records here: never READY.
    export = root / "requalify"
    result = json.loads((export / "requalify.json").read_bytes())
    assert result["schema"] == rq.SCHEMA and result["measurement"] is False and result["evidence"] is False
    assert result["mode"] == "qualification" and result["verdict"] == "FAILED"
    assert not (root / "store").exists() and not (root / "export").exists() and not (root / "update").exists()
    assert rq.owned_files(root) == []
    ownership = json.loads((export / "chain-ownership.json").read_bytes())["versions"]
    baseline, candidate = releases["baseline"]["version"], releases["candidate"]["version"]
    assert set(ownership) == {baseline, candidate}
    for row in ownership.values():
        assert row["parts"] == ["lifecycle", "engine_callbacks", "native_input"]
        assert row["import_ownership"]["stacked"]["vllm.v1.worker.gpu_model_runner"] == [
            "GPUModelRunner._model_forward", "GPUModelRunner._update_states"]
        assert row["import_ownership"]["native_composed"] == ["vllm.entrypoints.openai.completion.serving"]
        assert row["import_ownership"]["native_stacked"] == NATIVE_STACKED
        assert row["import_ownership"]["native_refused"] == {}
    if not approved:
        # Refused before any boot: no Deployment, no namespace, nothing sent.
        assert result["phase"] == "chain-ownership" and not created and not sent and not removed
        assert f"{baseline}:REQUALIFY_CHAIN_OWNERSHIP_UNAPPROVED" in result["reason_codes"]
        assert "REQUALIFY_CHAIN_OWNERSHIP_FAILED" in result["reason_codes"]
        return
    assert result["phase"] == "done" and removed == [root.name + "-baseline", root.name + "-candidate"]
    assert set(result["namespace_cleanup"].values()) == {"owned_namespace_removed"}
    # Same campaign overlay plus the native-input part; the re-qualification callback settings.
    for doc in (doc for doc in created if doc["kind"] == "Deployment"):
        container = doc["spec"]["template"]["spec"]["containers"][0]
        mounts = {row["mountPath"] for row in container["volumeMounts"]}
        assert {"/guard-native-input", "/guard-native-input/data", "/guard-sensor-chain"} <= mounts
        assert container["args"][-2:] == ["--middleware", "guard_lifecycle_sensor.Middleware"]
    for side in front.SIDES:
        settings = json.loads((root / side / "engine-callbacks" / "settings.json").read_bytes())
        assert settings["sampling_limits"] is True and settings["v1_kernel_graph"] is True
        assert settings["runner_consumption"] is True and settings["supply_watch"] is True
    assert len(sent) == 2 and sent[0][0][0]["request_id"].startswith("byul-rq-" + root.name + "-baseline-")
    for side, version in (("baseline", baseline), ("candidate", candidate)):
        report = json.loads((export / side / f"requalify-{version}.json").read_bytes())
        assert report["cases_sent"] is True and report["boot_ready"] is True
        assert report["teardown"] == {"workloads_removed": True, "namespace_cleanup": "owned_namespace_removed",
                                      "gpu_idle": True}
        assert report["overlay_qualification"]["qualified"], report
        assert any(row["path"].startswith("/guard-native-input/") for row in report["overlay_code"]["files"])
        assert report["cudagraph_mode"] == {"declared": "FULL_AND_PIECEWISE", "codes": []}
        # Empty journals: the chain checks fail and every bundle is refused by the review.
        assert "REQUALIFY_SELECTION_ROWS_MISMATCH" in report["chain_checks"]["codes"]
        # Empty journals: no callback rows of the native-stacked points; no native module is refused.
        assert {"REQUALIFY_NATIVE_STACKED_CALLBACK_ROWS_MISSING:vllm.v1.engine.input_processor:" + point
                for point in NATIVE_STACKED["vllm.v1.engine.input_processor"]} <= set(report["chain_checks"]["codes"])
        assert not [code for code in report["chain_checks"]["codes"] if code.startswith("REQUALIFY_NATIVE_REFUSED:")]
        assert set(report["producers"]) == set(registry.PRODUCER_KEYS)
        for key, row in report["producers"].items():
            assert row["bundle"] == key and row["review_codes"], row
            bundle = json.loads((export / side / "producers" / key / rq.BUNDLE_FILE).read_bytes())
            assert bundle["measurement"] is False and bundle["mode"] == "qualification" and bundle["version"] == version
    assert result["reviewable"] == {baseline: [], candidate: []}


# ------------------------------------------------------------------ the real native-input preparation
# requalify-460715b72684 (2026-12-06) stopped in `prepare-sensors` before any boot: the front-step
# test above replaces `prepare_native_input`, so the real path (the pinned reviewed-source gate, the
# profile row and the asset reads) never ran in CI. These run it in a fresh interpreter, once with
# pytest blocked exactly like a `--no-dev` node venv.

NATIVE_INPUT_PROGRAM = r"""
import json, os, shutil, sys, tempfile, types
from pathlib import Path
if sys.argv[1] == "without-pytest":
    sys.modules["pytest"] = None  # The node venv before the dev group fix: `import pytest` fails.
import campaign_update as front
import stock_capture as stock
from tools.mvp_versions import versions
fake = types.SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
fake.chown = lambda *args, **kwargs: None  # ENGINE_UID ownership needs root; nothing else changes.
front.os = fake
scratch = Path(tempfile.mkdtemp())  # Outside the repository: the output must not be under the sources.
try:
    folder = scratch / sys.argv[2]
    folder.mkdir()
    try:
        native = front.prepare_native_input(stock, folder, versions()[sys.argv[2]])
    except Exception as error:
        out = {**front.exception_record(error), "diagnostic": stock.diagnostic(error)}
    else:
        out = {"image": native["manifest"]["image"], "profile": native["manifest"]["profile"],
               "files": sorted(path.name for path in native["assets"].iterdir())}
finally:
    shutil.rmtree(scratch)
print(json.dumps(out))
"""


def _native_input(mode, side):
    import subprocess
    import sys
    completed = subprocess.run([sys.executable, "-B", "-c", NATIVE_INPUT_PROGRAM, mode, side], cwd=stock.UPDATE,
                               capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout.strip().splitlines()[-1])


def test_real_native_input_preparation_needs_the_dev_group_on_the_node():
    # The pinned gate imports the fixed B helper, which imports pytest: a `--no-dev` venv stops here.
    # campaign_local_run.sh installs the locked dev group for `--requalify` (the gate bytes are pinned).
    out = _native_input("without-pytest", "baseline")
    assert out["error_type"] == "ModuleNotFoundError" and out["missing_module"] == "pytest"
    assert out["diagnostic"] == "MAIN_CAPTURE_UNAVAILABLE"
    functions = [frame["function"] for frame in out["exception_frames"]]
    assert functions[:3] == ["<module>", "prepare_native_input", "prepare"] and "_helper" in functions


def test_real_native_input_preparation_of_the_baseline_image():
    from guard.adapters import vllm_native_input_profiles as profiles
    from tools.mvp_versions import versions
    out = _native_input("with-pytest", "baseline")
    assert "error_type" not in out, out
    profile = profiles.select(versions()["baseline"]["image"], runtime="cpython-3.12.3")
    assert out["image"] == versions()["baseline"]["image"] and out["profile"] == profile["id"]
    assert {"manifest.json", "settings.json", "sitecustomize.py", "data"} <= set(out["files"])


def test_real_native_input_preparation_of_the_candidate_image():
    # The 0.31.0 row is derived from the captured installed bytes (`tools/native_input_profile_row.py`,
    # `test_native_input_profile_row.py` checks it against the fixtures): the candidate side now prepares.
    from guard.adapters import vllm_native_input_profiles as profiles
    from tools.mvp_versions import versions
    out = _native_input("with-pytest", "candidate")
    assert "error_type" not in out, out
    profile = profiles.select(versions()["candidate"]["image"], runtime="cpython-3.12.3")
    assert out["image"] == versions()["candidate"]["image"] and out["profile"] == profile["id"]
    assert {"manifest.json", "settings.json", "sitecustomize.py", "data"} <= set(out["files"])


# ------------------------------------------------------------------ failure records of the front steps


@pytest.mark.parametrize("step", ["requalify", "preboot"])
def test_front_step_records_the_exception_type_and_frames(tmp_path, monkeypatch, step):
    import os
    from tools.mvp_versions import versions

    run_root = tmp_path / "runs"
    root = run_root / (step + "-test")
    root.mkdir(parents=True)
    monkeypatch.setattr(stock, "RUN_ROOT", run_root)
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.geteuid, fake_os.chown = (lambda: 0), (lambda *args, **kwargs: None)
    monkeypatch.setattr(front, "os", fake_os)
    monkeypatch.setenv("BYUL_SESSION_DEADLINE", "2099-01-01T00:00:00Z")
    monkeypatch.setattr(stock, "preflight", lambda reference: ({}, versions()))
    monkeypatch.setattr(stock, "require_model", lambda *args: {"files": []})
    monkeypatch.setattr(stock, "source_provenance", lambda *args: {})
    monkeypatch.setattr(front, "remove_stale_namespaces", lambda *args: None)
    monkeypatch.setattr(front, "release_gpu", lambda *args: ("owned-context", {"GPU-1"}))

    def import_fixed_helper():
        raise ModuleNotFoundError("No module named 'pytest'", name="pytest")

    def prepare_side(*args, **kwargs):
        import_fixed_helper()

    monkeypatch.setattr(front, "prepare_side", prepare_side)
    args = SimpleNamespace(root=root, kubeconfig=tmp_path / "kubeconfig", reference=tmp_path / "reference.json",
                           model_root=tmp_path / "model", requalify=step == "requalify", preboot=step == "preboot")
    assert getattr(front, step)(args) is False
    result = json.loads((root / step / f"{step}.json").read_bytes())
    prefix = "REQUALIFY_" if step == "requalify" else "PREBOOT_"
    assert result["phase"] == "prepare-sensors" and prefix + "PREPARE_SENSORS_FAILED" in result["reason_codes"]
    assert result["diagnostic"] == "MAIN_CAPTURE_UNAVAILABLE"
    assert result["error_type"] == "ModuleNotFoundError" and result["missing_module"] == "pytest"
    assert [frame["function"] for frame in result["exception_frames"]] == [step, "prepare_side", "import_fixed_helper"]
    assert all(set(frame) == {"file", "line", "function"} and type(frame["line"]) is int
               for frame in result["exception_frames"])
    assert result["exception_frames"][0]["file"] == "campaign_update.py"
    assert "No module named" not in json.dumps(result)  # The message itself is never kept.


def test_exception_record_keeps_only_a_plain_missing_module_name():
    record = front.exception_record(ModuleNotFoundError("x", name="pytest"))
    assert record == {"error_type": "ModuleNotFoundError", "exception_frames": [], "missing_module": "pytest"}
    assert "missing_module" not in front.exception_record(ModuleNotFoundError("x", name="/tmp/secret path"))
    assert front.exception_record(ValueError("free text")) == {"error_type": "ValueError", "exception_frames": []}
