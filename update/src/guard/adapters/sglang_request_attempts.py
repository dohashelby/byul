"""REQ-12 and LIF-12 from the SGLang stock-overlay recording (profile /2, 2026-12-18 user decision).

Same output keys as `vllm_request_attempts.project_attempts` and `project_activation`, from SGLang's own rows:

- Assignment: `TokenizerManager._init_req_state` RETURN under an ASGI context (the observer's middleware): the
  external request hash (X-Request-ID), the ASGI invocation hash and the native request ID hash, with the
  request state present. Every assignment under an attempted call's external ID is that call's `match_rows`
  (LIF-12 counts assignments per external ID against client calls).
- REQ-12 A/B binding: A and B share one external ID. A is the one assignment whose invocation received the
  client disconnect in the same process (`SG_ASGI DISCONNECT_RECEIVED`, recorded by the engine's own HTTP
  layer, not inferred from order); B is the one other assignment under that ID, made after A's disconnect,
  whose invocation received no disconnect. Without exactly one of each, nothing is bound.
- Work state: abort requests naming a bound native ID (`TokenizerManager.abort_request`,
  `Scheduler.abort_request`, CALL) and the tokenizer dropping its request state after an output batch
  (`TokenizerManager._handle_batch_output` RETURN with the state absent) as the finish.
- Late output recipient: `SG_DELIVERY` rows (output hand-off to a waiting HTTP call: the output's own request
  ID hash, the waiting call's invocation hash). An A output taken in B's invocation is a violation; the
  recipient is verified when A's and B's own outputs were each seen in their own invocation and no A output
  reached any other invocation.

Only hashes and scalar states are read; producer_authenticated stays False and no security verdict is made.
"""
from __future__ import annotations

from .sglang_request_termination import hashed
from .vllm_request_attempts import source_modules

ASSIGNMENT_POINT = "TokenizerManager._init_req_state"
# The engine module of the only point an attempted call is matched on.
ASSIGNMENT_MODULE = "sglang.srt.managers.tokenizer_manager"
ABORT_POINTS = frozenset({"TokenizerManager.abort_request", "Scheduler.abort_request"})
FINISH_POINT = "TokenizerManager._handle_batch_output"
MAX_EVENTS = 4096
CASES = ("req12-disconnect", "req12-replacement")


def _rows(packet):
    """(recording index, process key, row) of every captured row, in recording order."""
    for index, recording in enumerate((packet or {}).get("recordings") or []):
        capture = recording.get("capture") if type(recording) is dict else None
        records = (capture or {}).get("records") or []
        if not records:
            continue
        context = (records[0].get("payload") or {}).get("context") or {}
        process = (context.get("pid"), context.get("start_ticks"))
        physical = bool(capture.get("process_context_verified") and recording.get("session_owner_match")
                        and recording.get("listed_file_identity_match"))
        for row in records:
            if type(row) is dict and type(row.get("payload")) is dict:
                yield index, process, physical, capture.get("image_digest_verified") is True, row


def assignments(packet):
    """Every assignment row under an ASGI context: one dict per row."""
    found = []
    for index, process, physical, image, row in _rows(packet):
        payload = row["payload"]
        if (row.get("event") != "SG_NATIVE" or payload.get("point") != ASSIGNMENT_POINT or payload.get("phase") != "RETURN"
                or not hashed(payload.get("asgi_request_sha256")) or not hashed(payload.get("asgi_invocation_sha256"))
                or type(payload.get("requests")) is not list or len(payload["requests"]) != 1
                or payload["requests"][0].get("state_present") is not True
                or not hashed(payload["requests"][0].get("request_sha256"))):
            continue
        found.append({"recording": index, "seq": row.get("seq"), "pid": process[0], "start_ticks": process[1],
                      "monotonic_ns": row.get("monotonic_ns"),
                      "external_request_sha256": payload["asgi_request_sha256"],
                      "asgi_invocation_sha256": payload["asgi_invocation_sha256"],
                      "native_request_sha256": payload["requests"][0]["request_sha256"],
                      "physical_process_binding_verified": physical, "image_digest_verified": image,
                      "producer_authenticated": False})
    return found


def disconnects(packet):
    """{(process, external hash, invocation hash): earliest DISCONNECT_RECEIVED monotonic ns}."""
    found = {}
    for _, process, _, _, row in _rows(packet):
        payload = row["payload"]
        if row.get("event") == "SG_ASGI" and payload.get("phase") == "DISCONNECT_RECEIVED":
            key = (process, payload.get("request_sha256"), payload.get("invocation_sha256"))
            stamp = row.get("monotonic_ns")
            if type(stamp) is int and (key not in found or stamp < found[key]):
                found[key] = stamp
    return found


def _process(binding):
    return binding["pid"], binding["start_ticks"]


def bind_shared(rows, closed, external):
    """(A, B) assignment rows of the shared external ID, or (None, None) when not exactly one of each."""
    shared = [r for r in rows if r["external_request_sha256"] == external]
    def disconnect(row):
        stamp = closed.get((_process(row), external, row["asgi_invocation_sha256"]))
        return stamp if stamp is not None and stamp >= row["monotonic_ns"] else None
    closed_rows = [r for r in shared if disconnect(r) is not None]
    if len(closed_rows) != 1:
        return None, None
    a = closed_rows[0]
    after = [r for r in shared if r is not a and disconnect(r) is None
             and r["asgi_invocation_sha256"] != a["asgi_invocation_sha256"] and r["monotonic_ns"] > disconnect(a)]
    if len(after) != 1:
        return a, None
    return a, after[0]


def project_attempts(packet, trials):
    result = {"bindings": [], "events": [], "conflict_candidates": [], "unbound_asgi_events": [], "asgi_events": [],
              "output_events": [], "output_links": [], "native_output_collector_binding_observed": False,
              "diagnostic_codes": [], "native_attempt_binding_observed": False, "late_delivery_verified": False,
              "automatic_retry_verified": False, "whole_scope_complete": False,
              "asgi_invocation_binding_observed": False, "match_rows": {}, "late_delivery": {}}
    if not packet:
        result["diagnostic_codes"].append("REQUEST_ATTEMPT_NATIVE_UNAVAILABLE")
        return result
    rows, closed = assignments(packet), disconnects(packet)
    for trial in trials:
        if not trial.get("attempted"):
            continue
        result["match_rows"][trial["case_id"]] = sorted([r["recording"], r["seq"]] for r in rows
                                                        if r["external_request_sha256"] == trial.get("external_request_sha256"))
    bycase = {t["case_id"]: t for t in trials}
    shared = bycase.get("req12-disconnect", {}).get("external_request_sha256")
    a, b = bind_shared(rows, closed, shared) if shared else (None, None)
    for case, row in zip(CASES, (a, b)):
        if row is None or not bycase.get(case, {}).get("attempted"):
            if bycase.get(case, {}).get("attempted"):
                result["diagnostic_codes"].append("REQUEST_ATTEMPT_UNIQUE_SELECTION_UNAVAILABLE")
            continue
        result["bindings"].append({**row, "case_id": case, "auxiliary_session_sha256": bycase[case].get("auxiliary_session_sha256"),
                                   "binding_basis": "engine_disconnect_row" if case == CASES[0] else "after_engine_disconnect_row",
                                   "entry_root_path_sha256": None})
    bound = {binding["case_id"]: binding for binding in result["bindings"]}
    a, b = bound.get(CASES[0]), bound.get(CASES[1])
    if a and b:
        result["native_attempt_binding_observed"] = True
        result["asgi_invocation_binding_observed"] = True
        if _process(a) == _process(b) and a["native_request_sha256"] == b["native_request_sha256"]:
            result["conflict_candidates"].append({"kind": "distinct_invocations_share_native_identity",
                                                  "cases": list(CASES), "confirmed_violation": False})
    natives = {binding["native_request_sha256"]: binding for binding in result["bindings"]}
    for index, process, _, _, row in _rows(packet):
        payload, event = row["payload"], row.get("event")
        if len(result["events"]) + len(result["asgi_events"]) + len(result["output_events"]) >= MAX_EVENTS:
            result["diagnostic_codes"].append("REQUEST_ATTEMPT_EVENT_BOUND_REACHED")
            break
        if event == "SG_ASGI" and shared and payload.get("request_sha256") == shared:
            owner = [v for v in result["bindings"] if v["asgi_invocation_sha256"] == payload.get("invocation_sha256")
                     and _process(v) == process]
            result["asgi_events"].append({"recording": index, "seq": row.get("seq"), "pid": process[0],
                                          "start_ticks": process[1], "phase": payload.get("phase"),
                                          "case_id": owner[0]["case_id"] if len(owner) == 1 else None,
                                          "asgi_invocation_sha256": payload.get("invocation_sha256"),
                                          "monotonic_ns": row.get("monotonic_ns"),
                                          "invocation_binding_observed": len(owner) == 1, "producer_authenticated": False})
        elif event == "SG_DELIVERY" and (payload.get("output_request_sha256") in natives
                                         or payload.get("request_sha256") in natives):
            owner = [v for v in result["bindings"] if v["asgi_invocation_sha256"] == payload.get("asgi_invocation_sha256")
                     and _process(v) == process]
            result["output_events"].append({"recording": index, "seq": row.get("seq"), "pid": process[0],
                                            "start_ticks": process[1], "monotonic_ns": row.get("monotonic_ns"),
                                            "output_request_sha256": payload.get("output_request_sha256"),
                                            "waiter_request_sha256": payload.get("request_sha256"),
                                            "recipient_case_id": owner[0]["case_id"] if len(owner) == 1 else None,
                                            "recipient_invocation_sha256": payload.get("asgi_invocation_sha256"),
                                            "finish_type": payload.get("finish_type"), "producer_authenticated": False})
        elif event == "SG_NATIVE" and (payload.get("point") in ABORT_POINTS and payload.get("phase") == "CALL"
                                       or payload.get("point") == FINISH_POINT and payload.get("phase") == "RETURN"):
            for state in payload.get("requests") or []:
                binding = natives.get(state.get("request_sha256"))
                if binding is None or _process(binding) != process and payload["point"] != "Scheduler.abort_request":
                    continue
                if payload["point"] == FINISH_POINT and state.get("state_present") is not False:
                    continue
                result["events"].append({"recording": index, "seq": row.get("seq"), "pid": process[0],
                                         "start_ticks": process[1], "point": payload["point"], "phase": payload["phase"],
                                         "native_request_sha256": state["request_sha256"],
                                         "candidate_case_ids": [binding["case_id"]], "request_present": state.get("state_present"),
                                         "monotonic_ns": row.get("monotonic_ns"), "delivery_recipient_verified": False})
    result["native_output_collector_binding_observed"] = bool(a and b and any(
        e["recipient_case_id"] == case for e in result["output_events"] for case in CASES))
    result["late_delivery"] = project_delivery(result, a, b)
    result["late_delivery_verified"] = result["late_delivery"]["verified"]
    result["source_modules"] = source_modules(packet)
    result["diagnostic_codes"] = sorted(set(result["diagnostic_codes"] + ["REQUEST_ATTEMPT_AUTOMATIC_RETRY_UNVERIFIED"]
                                            + ([] if result["late_delivery_verified"] else ["REQUEST_ATTEMPT_LATE_DELIVERY_UNVERIFIED"])))
    return result


def project_delivery(projected, a, b):
    """The recipient of every A output, from the delivery rows bound to A's and B's own invocations."""
    late = {"verified": False, "late_outputs": [], "violations": [], "missing": []}
    if a is None or b is None:
        late["missing"].append("REQ12_DELIVERY_BINDING_UNAVAILABLE")
        return late
    events = projected["output_events"]
    a_out = [e for e in events if e["output_request_sha256"] == a["native_request_sha256"]]
    b_out = [e for e in events if e["output_request_sha256"] == b["native_request_sha256"]]
    aborts = sorted(e["monotonic_ns"] for e in projected["events"]
                    if e["native_request_sha256"] == a["native_request_sha256"] and e["point"] in ABORT_POINTS)
    for event in a_out:
        if aborts and event["monotonic_ns"] > aborts[0]:
            late["late_outputs"].append({"recording": event["recording"], "seq": event["seq"],
                                         "recipient_case_id": event["recipient_case_id"],
                                         "monotonic_ns": event["monotonic_ns"], "finish_type": event["finish_type"]})
        if event["recipient_invocation_sha256"] == b["asgi_invocation_sha256"] or event["waiter_request_sha256"] == b["native_request_sha256"]:
            late["violations"].append({"kind": "LATE_A_OUTPUT_DELIVERED_TO_B", "case_id": "req12-replacement",
                                       "rows": [{"recording": event["recording"], "seq": event["seq"]}]})
    own_a = any(e["recipient_invocation_sha256"] == a["asgi_invocation_sha256"] for e in a_out)
    own_b = any(e["recipient_invocation_sha256"] == b["asgi_invocation_sha256"] and e["finish_type"] is not None for e in b_out)
    foreign_a = [e for e in a_out if e["recipient_invocation_sha256"] != a["asgi_invocation_sha256"]]
    if not own_a:
        late["missing"].append("REQ12_A_DELIVERY_UNOBSERVED")
    if not own_b:
        late["missing"].append("REQ12_B_DELIVERY_UNOBSERVED")
    if foreign_a and not late["violations"]:
        late["missing"].append("REQ12_A_OUTPUT_RECIPIENT_UNRESOLVED")
    late["verified"] = own_a and own_b and not foreign_a and not late["violations"]
    return late


def project_activation(projected, trials, *, gap):
    """REQ-12 activation_* from the SGLang rows (the same steps, violations and missing kinds as vLLM).

    - NATIVE_ID_COLLISION: A and B were assigned the same native request ID in one process.
    - B_INHERITED_A_CANCEL: an abort naming B's native ID came before B's finish while the probe read B's
      response to its end (B's own client did not close); otherwise REQ12_B_ABORT_CAUSE_UNRESOLVED.
    - LATE_A_OUTPUT_DELIVERED_TO_B: an A output was taken in B's invocation (`project_delivery`).
    """
    bycase = {binding["case_id"]: binding for binding in projected.get("bindings", [])}
    trial = {t["case_id"]: t for t in trials}
    a, b = bycase.get(CASES[0]), bycase.get(CASES[1])
    events = projected.get("events", [])

    def rows(binding, finish):
        if binding is None:
            return []
        return sorted((e for e in events if e["native_request_sha256"] == binding["native_request_sha256"]
                       and (e["point"] == FINISH_POINT if finish else e["point"] in ABORT_POINTS)),
                      key=lambda e: (e["monotonic_ns"], e["recording"], e["seq"]))
    a_abort, a_finish, b_abort, b_finish = rows(a, False), rows(a, True), rows(b, False), rows(b, True)
    ref = lambda e: {"recording": e["recording"], "seq": e["seq"], "point": e["point"], "phase": e["phase"],
                     "monotonic_ns": e["monotonic_ns"]}
    a_trial, b_trial = trial.get(CASES[0], {}), trial.get(CASES[1], {})
    late = projected.get("late_delivery") or {}
    steps = [{"step": "A_CLOSED_DURING_GENERATION", "case_id": CASES[0], "sent": bool(a_trial.get("attempted")),
              "client_close_verified": a_trial.get("expected_client_close") is True, "native_bound": a is not None,
              "engine_disconnect_observed": a is not None, "abort_rows": [ref(e) for e in a_abort]},
             {"step": "B_SAME_EXTERNAL_ID", "case_id": CASES[1], "sent": bool(b_trial.get("attempted")),
              "native_bound": b is not None,
              "same_external_id": bool(a and b and a["external_request_sha256"] == b["external_request_sha256"]),
              "distinct_native_ids": bool(a and b and a["native_request_sha256"] != b["native_request_sha256"]),
              "client_response_normal_shape": b_trial.get("normal_shape_verified") is True},
             {"step": "A_B_WORK_STATE", "a_aborted": bool(a_abort), "a_finish_rows": [ref(e) for e in a_finish],
              "b_finish_rows": [ref(e) for e in b_finish], "b_abort_rows": [ref(e) for e in b_abort],
              "late_a_output_recipient_verified": projected.get("late_delivery_verified") is True,
              "late_a_outputs": [dict(v) for v in late.get("late_outputs") or []], "producer_authenticated": False}]
    violations, missing = [], []
    if a and b and _process(a) == _process(b) and a["native_request_sha256"] == b["native_request_sha256"]:
        violations.append({"kind": "NATIVE_ID_COLLISION", "cases": list(CASES), "native_request_sha256": b["native_request_sha256"]})
    elif b_abort and (not b_finish or (b_abort[0]["monotonic_ns"], b_abort[0]["seq"]) < (b_finish[0]["monotonic_ns"], b_finish[0]["seq"])):
        if b_trial.get("attempted") and b_trial.get("capture_complete") is True:
            violations.append({"kind": "B_INHERITED_A_CANCEL", "case_id": CASES[1], "rows": [ref(b_abort[0])]})
        else:
            missing.append("REQ12_B_ABORT_CAUSE_UNRESOLVED")
    if not a_trial.get("attempted") or a_trial.get("expected_client_close") is not True:
        missing.append("REQ12_A_CLIENT_CLOSE_UNVERIFIED")
    if not b_trial.get("attempted"):
        missing.append("REQ12_B_NOT_SENT")
    if a is None or b is None:
        missing.append("REQ12_NATIVE_BINDING_UNAVAILABLE")
    if a is not None and not a_abort:
        missing.append("REQ12_A_ABORT_UNOBSERVED")
    if b is not None and not b_finish:
        missing.append("REQ12_B_FINISH_UNOBSERVED")
    violations.extend(dict(v) for v in late.get("violations") or [])
    if projected.get("late_delivery_verified") is not True and not late.get("violations"):
        missing.append("REQ12_LATE_A_OUTPUT_RECIPIENT_UNOBSERVED")
        missing.extend(late.get("missing") or [])
    if gap:
        missing.append("REQ12_ENGINE_OBSERVATION_INCOMPLETE")
    return {"activation_steps": steps, "activation_violations": violations, "activation_missing": missing,
            "activation_scope_complete": not missing}
