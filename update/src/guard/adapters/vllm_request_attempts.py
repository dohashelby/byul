"""Source-correlated request attempts; session tags never replace native IDs."""
from __future__ import annotations
import hashlib
from .vllm_lifecycle_links import assignment, asgi_assignment, fresh_assignment
from . import vllm_attempt_sensor as attempt_sensor
from . import vllm_request_output_sensor as output_sensor
from .vllm_request_outputs import project_outputs
from .vllm_output_delivery import project_delivery

MAX_EVENTS=4096


def project_attempts(packet,trials,*,binding_hashes=None):
    result={"bindings":[],"events":[],"conflict_candidates":[],"unbound_asgi_events":[],"asgi_events":[],
        "output_events":[],"output_links":[],"native_output_collector_binding_observed":False,
        "diagnostic_codes":[],"native_attempt_binding_observed":False,"late_delivery_verified":False,
        "automatic_retry_verified":False,"whole_scope_complete":False,"asgi_invocation_binding_observed":False,
        "match_rows":{}}
    if not packet:
        result["diagnostic_codes"].append("REQUEST_ATTEMPT_NATIVE_UNAVAILABLE");return result
    fresh_profile=any(r['capture']['records'][0]['payload'].get('profile')=='vllm-native-lifecycle-metadata/28'
        for r in packet.get('recordings',[]) if r.get('capture'))
    for trial in trials:
        if not trial.get("attempted"):continue
        matches=[]
        for index,recording in enumerate(packet.get("recordings",[])):
            capture=recording.get("capture")
            if not capture:continue
            rows=capture["records"];context=rows[0]["payload"]["context"]
            if rows[0]['payload'].get('profile')=='vllm-native-lifecycle-metadata/28':
                selected_hash=(binding_hashes or {}).get(trial['case_id'])
                for row,meta in fresh_assignment(rows,selected_hash):
                    matches.append({'case_id':trial['case_id'],'recording':index,'seq':row['seq'],
                        'pid':context['pid'],'start_ticks':context['start_ticks'],
                        'native_request_sha256':meta['native_request_sha256'],
                        'external_request_sha256':selected_hash,
                        'auxiliary_session_sha256':trial['auxiliary_session_sha256'],
                        'asgi_invocation_sha256':meta['asgi_invocation_sha256'],'producer_authenticated':False,
                        'entry_root_path_sha256':None,
                        'physical_process_binding_verified':bool(capture.get('process_context_verified') and recording.get('session_owner_match')
                            and recording.get('listed_file_identity_match')),
                        'image_digest_verified':capture.get('image_digest_verified') is True})
                continue
            selected=[r for r in rows if r["event"]=="SELECTION" and r["payload"]["phase"]=="RETURN"
                and r["payload"]["point"]=="InputProcessor.assign_request_id"
                and r["payload"]["metadata"]["request_selection"].get("asgi_request_sha256")==trial["external_request_sha256"]
                and r["payload"]["metadata"]["request_selection"].get("session_observed") is True
                and r["payload"]["metadata"]["request_selection"].get("selected_session_sha256")==trial["auxiliary_session_sha256"]
                and r["payload"]["metadata"]["request_selection"].get("entry_path_sha256")==hashlib.sha256(b"/v1/completions").hexdigest()
                and r["payload"]["metadata"]["request_selection"].get("entry_method_sha256")==hashlib.sha256(b"POST").hexdigest()]
            for row in rows:
                pair=assignment(row) if row["event"]=="NATIVE" else None
                if pair is None or asgi_assignment(row)!=trial["external_request_sha256"]:continue
                aligned=[s for s in selected if s["payload"]["metadata"]["request_selection"].get("request_id_observed") is True
                    and s["payload"]["metadata"]["request_selection"].get("selected_request_id_sha256")==pair[1]]
                if len(aligned)!=1:continue
                meta=aligned[0]["payload"]["metadata"]["request_selection"]
                if not meta.get("asgi_invocation_sha256"):continue
                matches.append({"case_id":trial["case_id"],"recording":index,"seq":row["seq"],
                    "pid":context["pid"],"start_ticks":context["start_ticks"],"native_request_sha256":pair[1],
                    "external_request_sha256":trial["external_request_sha256"],"auxiliary_session_sha256":trial["auxiliary_session_sha256"],
                    "asgi_invocation_sha256":meta["asgi_invocation_sha256"],"producer_authenticated":False,
                    "entry_root_path_sha256":meta.get("entry_root_path_sha256"),
                    "physical_process_binding_verified":bool(capture.get("process_context_verified") and recording.get("session_owner_match")
                        and recording.get("listed_file_identity_match")),"image_digest_verified":capture.get("image_digest_verified") is True})
        result["match_rows"][trial["case_id"]]=sorted([m["recording"],m["seq"]] for m in matches)
        if len(matches)==1:result["bindings"].append(matches[0])
        else:result["diagnostic_codes"].append("REQUEST_ATTEMPT_UNIQUE_SELECTION_UNAVAILABLE")
    bycase={b["case_id"]:b for b in result["bindings"]}
    a,b=(bycase.get("req12-"+s) for s in ("disconnect","replacement"))
    if a and b and not fresh_profile:
        result["native_attempt_binding_observed"]=True
        same_process=(a["pid"],a["start_ticks"],a["recording"])==(b["pid"],b["start_ticks"],b["recording"])
        if same_process and (a["native_request_sha256"]==b["native_request_sha256"] or a["asgi_invocation_sha256"]==b["asgi_invocation_sha256"]):
            result["conflict_candidates"].append({"kind":"distinct_auxiliary_sessions_share_native_or_invocation_identity",
                "cases":[a["case_id"],b["case_id"]],"confirmed_violation":False})
    shared=a["external_request_sha256"] if a else None
    for index,recording in enumerate(packet.get("recordings",[])):
        capture=recording.get("capture")
        if not capture:continue
        context=capture["records"][0]["payload"]["context"]
        for row in capture["records"]:
            if len(result["events"])+len(result["unbound_asgi_events"])+len(result["asgi_events"])>=MAX_EVENTS:
                result["diagnostic_codes"].append("REQUEST_ATTEMPT_EVENT_BOUND_REACHED")
                return result
            payload=row["payload"]
            if row["event"]=="ATTEMPT" and capture["records"][0]["payload"]["profile"]in {attempt_sensor.PROFILE,output_sensor.PROFILE}:
                aligned=[v for v in result["bindings"] if v["recording"]==index
                    and v["asgi_invocation_sha256"]==payload["asgi_invocation_sha256"]
                    and v["external_request_sha256"]==payload["asgi_request_sha256"]
                    and v["entry_root_path_sha256"]==payload["entry_root_path_sha256"]]
                matched=len(aligned)==1 and aligned[0]["physical_process_binding_verified"] and payload["context_live"]
                result["asgi_events"].append({"recording":index,"seq":row["seq"],"pid":context["pid"],"start_ticks":context["start_ticks"],
                    "case_id":aligned[0]["case_id"] if matched else None,"candidate_case_ids":[v["case_id"] for v in aligned],
                    "asgi_invocation_sha256":payload["asgi_invocation_sha256"],"native_request_sha256":aligned[0]["native_request_sha256"] if matched else None,
                    "monotonic_ns":row["monotonic_ns"],"phase":payload["phase"],"context_live":payload["context_live"],
                    "body_bytes":payload["body_bytes"],"body_sha256":payload["body_sha256"],"body_hash_complete":payload["body_hash_complete"],
                    "more_body":payload["more_body"],"observer_runtime":payload["observer_runtime"],"observer_code_sha256":payload["observer_code_sha256"],
                    "observer_code_contract_matched":True,"invocation_binding_observed":bool(matched),
                    "client_receipt_verified":False,"native_output_origin_verified":False,"producer_authenticated":False})
                if capture["summary"].get("attempt_incomplete_invocations"):
                    result["diagnostic_codes"].append("REQUEST_ATTEMPT_INVOCATION_CAPTURE_INCOMPLETE")
            if row["event"]=="ASGI" and shared and payload["request_sha256"]==shared:
                # Existing ASGI rows contain no invocation/native-attempt ID.
                # Neither sequence order nor a repeated header can disambiguate delivery.
                result["unbound_asgi_events"].append({"recording":index,"seq":row["seq"],"phase":payload["phase"],
                    "monotonic_ns":row["monotonic_ns"],"more_body":payload["more_body"],"attempt_case_id":None})
            if row["event"]!="NATIVE":continue
            point=payload["point"]
            if not point.startswith(("OutputProcessor.","AsyncLLM.","EngineCore.","Scheduler.","GPUModelRunner.","InputBatch.")):continue
            for state in payload["requests"]:
                bindings=[v for v in result["bindings"] if v["native_request_sha256"]==state["request_sha256"]]
                if not bindings:continue
                if len(result["events"])+len(result["unbound_asgi_events"])+len(result["asgi_events"])>=MAX_EVENTS:
                    result["diagnostic_codes"].append("REQUEST_ATTEMPT_EVENT_BOUND_REACHED");return result
                result["events"].append({"recording":index,"seq":row["seq"],"pid":context["pid"],"start_ticks":context["start_ticks"],
                    "point":point,"phase":payload["phase"],"native_request_sha256":state["request_sha256"],
                    "candidate_case_ids":[v["case_id"] for v in bindings],"request_present":state["request_present"],
                    "output_state_present":state["output_state_present"],"batch_row_present":state["batch_row_present"],
                    "monotonic_ns":row["monotonic_ns"],"delivery_recipient_verified":False})
    result["asgi_invocation_binding_observed"]=all(any(e["case_id"]=="req12-"+case and e["invocation_binding_observed"] for e in result["asgi_events"])
        for case in ("disconnect","replacement"))
    if result["asgi_events"]:
        for trial in trials:
            if trial.get("normal_shape_verified") and not any(e["case_id"]==trial["case_id"] and e["phase"]=="BODY_SEND_RETURN" for e in result["asgi_events"]):
                result["diagnostic_codes"].append("REQUEST_ATTEMPT_BODY_CALLBACK_UNAVAILABLE")
    project_outputs(packet,result)
    if not fresh_profile:
        # REQ-12 late A output recipient from the composite OUTPUT_DELIVERY rows (2026-12-07).
        project_delivery(packet,result)
    result["source_modules"]=source_modules(packet)
    result["diagnostic_codes"]=sorted(set(result["diagnostic_codes"]+["REQUEST_ATTEMPT_AUTOMATIC_RETRY_UNVERIFIED"]
        + ([] if result["late_delivery_verified"] else ["REQUEST_ATTEMPT_LATE_DELIVERY_UNVERIFIED"])
        + (['REQUEST_ATTEMPT_NATIVE_ATTEMPT_UNOBSERVED'] if fresh_profile else [])))
    return result


def source_modules(packet):
    """Engine modules the lifecycle loader checked against their pinned bytes before running them.

    One row per (module, source SHA-256, code SHA-256) from verified MODULE rows; a module also
    reported unverified in any recording is listed in `unverified` instead. Source basis only:
    which reviewed engine sources actually ran, never a claim about what they do.
    """
    verified,unverified={},set()
    for recording in (packet or {}).get("recordings",[]):
        capture=recording.get("capture") or {}
        for row in capture.get("records") or []:
            if row.get("event")!="MODULE":continue
            payload=row.get("payload") or {}
            module=payload.get("module")
            if type(module) is not str:continue
            if payload.get("verified") is True and type(payload.get("source_sha256")) is str:
                verified[(module,payload["source_sha256"],payload.get("code_sha256"))]=None
            else:unverified.add(module)
    return {"verified":[{"module":m,"source_sha256":s,"code_sha256":c} for m,s,c in sorted(verified) if m not in unverified],
        "unverified":sorted(unverified)}


# The engine module of the only point `project_attempts` matches a call on (InputProcessor.assign_request_id).
ASSIGNMENT_MODULE="vllm.v1.engine.input_processor"


def own_row_causes(projected,trials,*,module=None):
    """Cause codes when no attempted call matched any engine row (2026-12-04, LIF-12 run 14).

    Names why a shared-session coverage check had no own row to anchor on; it never decides
    coverage and never replaces the coverage gap code:
    - REQUEST_ATTEMPT_OWN_ROWS_UNOBSERVED: calls were sent, none matched an engine assignment row.
    - REQUEST_ATTEMPT_ASSIGNMENT_MODULE_UNVERIFIED: in addition, no verified MODULE row names the
      assignment module, so the request-path sensor most likely never wrapped it (an install
      defect such as a competing import Finder, not an engine behaviour).
    Empty when no call was attempted or at least one call matched a row.
    """
    attempted=[t["case_id"] for t in trials if t.get("attempted")]
    matched=(projected or {}).get("match_rows") or {}
    if not attempted or any(matched.get(case) for case in attempted):return []
    verified=((projected or {}).get("source_modules") or {}).get("verified") or []
    return ["REQUEST_ATTEMPT_OWN_ROWS_UNOBSERVED"]+(
        [] if any(type(m) is dict and m.get("module")==(module or ASSIGNMENT_MODULE) for m in verified)
        else ["REQUEST_ATTEMPT_ASSIGNMENT_MODULE_UNVERIFIED"])


ABORT_POINTS=frozenset({"OutputProcessor.abort_requests","AsyncLLM.abort","EngineCore.abort_requests"})
FINISH_POINTS=frozenset({"OutputProcessor._finish_request"})


def project_activation(projected,trials,*,gap):
    """REQ-12 activation_* from the original engine records only.

    Steps follow the pack steps: A closed during generation, a new B under the same
    external ID, then A's and B's engine work states. Violations come only from rows
    bound to a native request ID through the reviewed selection context:
    - NATIVE_ID_COLLISION: A and B selected the same native request ID in one process.
    - B_INHERITED_A_CANCEL: B's native ID reached an abort point before any finish of B, while the
      probe read B's response to its end (B's own client did not close); otherwise the abort
      cause stays missing (REQ12_B_ABORT_CAUSE_UNRESOLVED).
    The client-side comparison (B's response shape) is supporting detail and never a
    violation: both bodies come from the same prompt, so a shared prefix proves nothing.
    - LATE_A_OUTPUT_DELIVERED_TO_B: an A output made or handed off after A's abort was taken in
      B's live ASGI invocation (`vllm_output_delivery.project_delivery`, OUTPUT_DELIVERY rows).
    The late A output's recipient needs invocation-bound output delivery rows; the existing ASGI
    rows carry only the shared external ID, so without them it stays missing (with its causes).
    """
    bycase={b["case_id"]:b for b in projected.get("bindings",[])}
    trial={t["case_id"]:t for t in trials}
    a,b=bycase.get("req12-disconnect"),bycase.get("req12-replacement")
    events=projected.get("events",[])
    def rows(binding,points):
        if binding is None:return []
        return sorted((e for e in events if e["native_request_sha256"]==binding["native_request_sha256"]
            and e["recording"]==binding["recording"] and e["point"] in points),key=lambda e:(e["monotonic_ns"],e["seq"]))
    a_abort,a_finish,b_abort,b_finish=rows(a,ABORT_POINTS),rows(a,FINISH_POINTS),rows(b,ABORT_POINTS),rows(b,FINISH_POINTS)
    ref=lambda e:{"recording":e["recording"],"seq":e["seq"],"point":e["point"],"phase":e["phase"],"monotonic_ns":e["monotonic_ns"]}
    a_trial,b_trial=trial.get("req12-disconnect",{}),trial.get("req12-replacement",{})
    steps=[{"step":"A_CLOSED_DURING_GENERATION","case_id":"req12-disconnect","sent":bool(a_trial.get("attempted")),
            "client_close_verified":a_trial.get("expected_client_close") is True,"native_bound":a is not None,
            "abort_rows":[ref(e) for e in a_abort]},
           {"step":"B_SAME_EXTERNAL_ID","case_id":"req12-replacement","sent":bool(b_trial.get("attempted")),
            "native_bound":b is not None,
            "same_external_id":bool(a and b and a["external_request_sha256"]==b["external_request_sha256"]),
            "distinct_native_ids":bool(a and b and a["native_request_sha256"]!=b["native_request_sha256"]),
            "client_response_normal_shape":b_trial.get("normal_shape_verified") is True},
           {"step":"A_B_WORK_STATE","a_aborted":bool(a_abort),"a_finish_rows":[ref(e) for e in a_finish],
            "b_finish_rows":[ref(e) for e in b_finish],"b_abort_rows":[ref(e) for e in b_abort],
            "late_a_output_recipient_verified":projected.get("late_delivery_verified") is True,
            "late_a_outputs":[dict(v) for v in (projected.get("late_delivery") or {}).get("late_outputs") or []],
            "producer_authenticated":False}]
    violations,missing=[],[]
    if a and b and (a["pid"],a["start_ticks"],a["recording"])==(b["pid"],b["start_ticks"],b["recording"]) and a["native_request_sha256"]==b["native_request_sha256"]:
        violations.append({"kind":"NATIVE_ID_COLLISION","cases":["req12-disconnect","req12-replacement"],
            "native_request_sha256":b["native_request_sha256"]})
    elif b_abort and (not b_finish or (b_abort[0]["monotonic_ns"],b_abort[0]["seq"])<(b_finish[0]["monotonic_ns"],b_finish[0]["seq"])):
        # Only when B's own client did not close: the probe read B's response to its end. A B the
        # probe left early (timeout, read error) may have been aborted by its own close.
        if b_trial.get("attempted") and b_trial.get("capture_complete") is True:
            violations.append({"kind":"B_INHERITED_A_CANCEL","case_id":"req12-replacement","rows":[ref(b_abort[0])]})
        else:missing.append("REQ12_B_ABORT_CAUSE_UNRESOLVED")
    if not a_trial.get("attempted") or a_trial.get("expected_client_close") is not True:missing.append("REQ12_A_CLIENT_CLOSE_UNVERIFIED")
    if not b_trial.get("attempted"):missing.append("REQ12_B_NOT_SENT")
    if a is None or b is None:missing.append("REQ12_NATIVE_BINDING_UNAVAILABLE")
    if a is not None and not a_abort:missing.append("REQ12_A_ABORT_UNOBSERVED")
    if b is not None and not b_finish:missing.append("REQ12_B_FINISH_UNOBSERVED")
    # Late A output recipient (2026-12-07): OUTPUT_DELIVERY rows bound to A's and B's own calls.
    late=projected.get("late_delivery") or {}
    violations.extend(dict(v) for v in late.get("violations") or [])
    if projected.get("late_delivery_verified") is not True and not late.get("violations"):
        missing.append("REQ12_LATE_A_OUTPUT_RECIPIENT_UNOBSERVED")
        missing.extend(late.get("missing") or [])
    if gap:missing.append("REQ12_ENGINE_OBSERVATION_INCOMPLETE")
    return {"activation_steps":steps,"activation_violations":violations,"activation_missing":missing,
        "activation_scope_complete":not missing}
