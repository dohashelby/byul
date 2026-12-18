"""REQ12 procedure through the existing request_termination Kubernetes plugin."""
from __future__ import annotations
import uuid
from guard.adapters.vllm_request_attempts import own_row_causes,project_activation,project_attempts
from guard.adapters import vllm_attempt_sensor as attempt_sensor
from guard.adapters import vllm_request_output_sensor as output_sensor
from guard.models import canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import REQUEST_ATTEMPTS_PROFILE
from .kubernetes_request_termination import KubernetesRequestTerminationExecutor,_time
from .kubernetes_lifecycle_capture import KubernetesLifecycleReader
from .lifecycle_session import capture_session
from . import declared_record_absence, sensor_overlay_target
from guard.configuration import SHARED_LIFECYCLE_OPTION
from guard.adapters.sglang_lifecycle_release_rows import CAMPAIGN_PROFILE as _SGLANG_CAMPAIGN
from guard.adapters import sglang_request_attempts as sglang_attempts


def shared_checkpoint_covered(packet,match_rows):
    """Live checkpoint coverage of a shared session past this check's last own engine row.

    No seal: every recording must end in a checkpoint written after the latest row
    matched to this check's calls, with a stable census (decision A, 2026-11-30). A
    recording its process closed by exiting before this check's earliest matched row,
    and holding none of them, counts only under `lifecycle_checkpoint.exit_closed`
    (2026-12-04 user decision).
    """
    from . import shared_session
    try:
        if not packet:return False
        rows={(index,row["seq"]):row["monotonic_ns"] for index,item in enumerate(packet["recordings"])
            for row in (item.get("capture") or {}).get("records") or []}
        own=[rows[(index,seq)] for matches in match_rows.values() for index,seq in matches if (index,seq) in rows]
        if not own:return False
        anchor,owned=shared_session.exit_anchor(packet,match_rows)
        return shared_session.covered(packet,max(own),exit_anchor=anchor,owned=owned)
    except (KeyError,TypeError,ValueError):return False

def attempt_challenges(steps,trials,*,captured):
    """REQ-12 challenge records, in the pack's own step wording.

    A step is attempted only when its requests were actually sent (and, for the close,
    the client close was observed) and, for the comparison, the engine records were
    actually read. Incomplete observation stays in activation_missing, not here.
    """
    steps=tuple(steps or ())
    if len(steps)!=3:return []
    bycase={t["case_id"]:t for t in trials}
    a,b=bycase.get("req12-disconnect",{}),bycase.get("req12-replacement",{})
    closed=bool(a.get("attempted") and a.get("expected_client_close") is True)
    sent_b=bool(b.get("attempted") and b.get("outcome") is not None)
    return [
        {"step":steps[0],"attempted":closed,"observations":{"case_id":"req12-disconnect","applied":"connection_close",
            "note":"the engine has no cancel API; a client close during streaming generation takes the disconnect path"}},
        {"step":steps[1],"attempted":bool(closed and sent_b),"observations":{"case_id":"req12-replacement"}},
        {"step":steps[2],"attempted":bool(closed and sent_b and captured),
            "observations":{"engine_records_read":bool(captured),"basis":"original engine records; client receipt is supporting only"}},
    ]


def declared_attempt_challenges(steps,cause):
    """REQ-12 challenge records on the declared engine-record absence branch (2026-12-13).

    A's close and B's replacement exist only to be compared in the engine records the release
    declares absent, so neither is sent and no step is attempted.
    """
    steps=tuple(steps or ())
    if len(steps)!=3:return []
    return [
        {"step":steps[0],"attempted":False,"observations":{"case_id":"req12-disconnect","sent":False,"cause":cause,
            "diagnostic_code":DECLARED_CLOSE_NOT_SENT}},
        {"step":steps[1],"attempted":False,"observations":{"case_id":"req12-replacement","sent":False,"cause":cause}},
        {"step":steps[2],"attempted":False,"observations":{"engine_records_read":False,"cause":cause}},
    ]


# Declared engine-record absence branch (2026-12-13).
DECLARED_CODES={"probe":"REQUEST_ATTEMPT_PROBE_UNAVAILABLE","shape":"REQUEST_ATTEMPT_NORMAL_CONTROL_UNVERIFIED",
    "window":"REQUEST_ATTEMPT_POLICY_WINDOW_UNVERIFIED"}
DECLARED_CASES=(("req12-normal-first","normal"),("req12-normal-repeat","normal"),("req12-after","after"))
DECLARED_CLOSE_NOT_SENT="REQUEST_ATTEMPT_CLOSE_NOT_SENT_ENGINE_RECORDS_ABSENT"
DECLARED_MISSING=("REQ12_ENGINE_RECORDS_NOT_READ","REQ12_CLOSE_AND_REPLACEMENT_NOT_SENT")


PROFILE="kubernetes-request-attempt-observation-v1"
POLICY_TYPES={"attempt_environment_sha256":"str","attempt_target_sha256":"str","attempt_validity_start":"str","attempt_validity_end":"str"}
OBSERVATIONS={"request_attempt_trials":"list","request_attempt_native_bindings":"list","request_attempt_native_events":"list",
    "request_attempt_conflict_candidates":"list","request_attempt_unbound_asgi_events":"list","native_attempt_binding_observed":"bool",
    "late_delivery_verified":"bool","automatic_retry_verified":"bool","request_attempt_scope_complete":"bool",
    "request_attempt_asgi_events":"list","asgi_invocation_binding_observed":"bool",
    "request_attempt_output_events":"list","request_attempt_output_links":"list","native_output_collector_binding_observed":"bool",
    "activation_steps":"list","activation_violations":"list","activation_missing":"list","activation_scope_complete":"bool"}
CASES=("normal-first","normal-repeat","disconnect","replacement","after")

def normalize_policy(values):
    try:
        import re
        if type(values) is not dict or set(values)!=set(POLICY_TYPES):raise ValueError
        if any(type(values[k]) is not str or re.fullmatch(r"[0-9a-f]{64}",values[k]) is None
            for k in ("attempt_environment_sha256","attempt_target_sha256")):raise ValueError
        start,end=(_time(values[k]) for k in ("attempt_validity_start","attempt_validity_end"))
        if not 0<(end-start).total_seconds()<=600:raise ValueError
        return start,end
    except (KeyError,TypeError,ValueError):raise ValueError("REQUEST_ATTEMPT_POLICY_INVALID") from None


class KubernetesRequestAttemptsExecutor(KubernetesRequestTerminationExecutor):
    version="0.3.0";check_id="REQ-12";collection_profile=PROFILE;policy_prefix="attempt"
    policy_normalizer=staticmethod(normalize_policy);transport_profile=REQUEST_ATTEMPTS_PROFILE
    supported_native_profiles=KubernetesRequestTerminationExecutor.supported_native_profiles|{attempt_sensor.PROFILE,output_sensor.PROFILE}
    declared_procedures={PROFILE:"req12"}

    def _collect_declared(self,ctx):
        """REQ-12 on the declared branch: the two normal calls sharing one external ID and the after call.

        The auxiliary `session_id` body tag exists only to separate native selections in the engine records,
        which are declared absent, so the normal requests carry the plain normal body (no tag).
        """
        start,end=normalize_policy(ctx.policy_values)
        absence=ctx._declared_absence;cause=absence["cause"];diagnostics=[]
        sent=declared_record_absence.send_procedure(ctx.cprobe,"req12",DECLARED_CASES,start,end,diagnostics,DECLARED_CODES)
        for row in sent:
            row["external_request_sha256"]=row.pop("request_id_sha256");row["auxiliary_session_sent"]=False
        bycase={row["case_id"]:row for row in sent}
        trials=[bycase["req12-normal-first"],bycase["req12-normal-repeat"],
            *({"case_id":case,"attempted":False,"diagnostic":DECLARED_CLOSE_NOT_SENT,"cause":cause}
              for case in ("req12-disconnect","req12-replacement")),bycase["req12-after"]]
        http=declared_record_absence.report(ctx.cprobe,diagnostics,"REQUEST_ATTEMPT_HTTP_REPORT_UNAVAILABLE")
        codes=self._declared_gap(ctx,diagnostics,http)
        summary={"profile":PROFILE,"trials":trials,"native":None,"diagnostic_codes":sorted(set(codes)),
            "fixture":declared_record_absence.fixture(PROFILE,"req12"),"whole_scope_complete":False,
            "late_delivery_verified":False,"captured":False,"http_transport":http,
            "declared_record_absence":declared_record_absence.summary_record(absence,self.cfg),
            "scope":"two normal calls under one external ID and one after call; the release declares the engine records absent, so no close, replacement or engine record"}
        missing=[cause,*DECLARED_MISSING]
        if ctx._termination_gap:missing.append("REQ12_NORMAL_PROCEDURE_INCOMPLETE")
        values={"request_attempt_trials":trials,"request_attempt_native_bindings":[],"request_attempt_native_events":[],
            "request_attempt_conflict_candidates":[],"request_attempt_unbound_asgi_events":[],
            "native_attempt_binding_observed":False,"request_attempt_asgi_events":[],"asgi_invocation_binding_observed":False,
            "request_attempt_output_events":[],"request_attempt_output_links":[],"native_output_collector_binding_observed":False,
            "late_delivery_verified":False,"automatic_retry_verified":False,"request_attempt_scope_complete":False,
            "activation_steps":[],"activation_violations":[],"activation_missing":missing,"activation_scope_complete":False}
        normal={"attempted":bool(bycase["req12-normal-first"]["attempted"]),
            "succeeded":all(bycase[c]["normal_shape_verified"] is True for c in ("req12-normal-first","req12-normal-repeat")),
            "detail":"Two explicit noncancelled requests share an external ID; the engine records are declared absent."}
        challenges=declared_attempt_challenges(getattr(getattr(ctx,"check",None),"challenge_steps",()),cause)
        return {k:{"value":v,"collected":True} for k,v in values.items()},normal,challenges,summary

    def collect(self,ctx):
        if getattr(ctx,"_declared_absence",None) is not None:return self._collect_declared(ctx)
        start,end=normalize_policy(ctx.policy_values);token=uuid.uuid4().hex
        sglang=ctx._termination_prepared["profile"]==_SGLANG_CAMPAIGN
        shared=self.cfg.get(SHARED_LIFECYCLE_OPTION) is True
        summary={"profile":PROFILE,"trials":[],"native":None,"diagnostic_codes":[],
            "fixture":{"profile":PROFILE},"whole_scope_complete":False,"late_delivery_verified":False,
            "scope":"explicit repeated external IDs; auxiliary session tags separate native selections, not native attempt IDs or automatic retry"}
        target={"schema":"guard-kubernetes-lifecycle-target/1","lab":ctx.target["lab"],"run_id":ctx.cprobe.binding["run_id"],
            "environment_ref":ctx.env.ref().model_dump(mode="json"),
            "kubernetes":{"context":ctx.cprobe.binding["context"],"engine":ctx.cprobe.binding["engine"]}}
        reader=None;packet=None;bycase={};sealed=False;binding_hashes={};overlay=None
        try:
            # A stock target reads its sensor records only under its exact declared overlay (2026-12-03 D1).
            overlay=sensor_overlay_target.for_reader(ctx.target,ctx.cprobe,summary)
            reader=KubernetesLifecycleReader(target,ctx.env,ctx._termination_prepared,runner=self.runner,
                binary=self.cfg.get("kubectl_binary","kubectl"),duration=self.cfg.get("max_duration_seconds",120),
                node_image_verification=self.cfg.get("node_image_verification"),overlay_qualification=overlay)
            reader.snapshot()
            for case in CASES:
                if case in {"disconnect","replacement"} and not all(bycase.get(c,{}).get("normal_shape_verified") for c in CASES[:2]):continue
                if case=="replacement" and not bycase.get("disconnect",{}).get("expected_client_close"):continue
                group="normal" if case.startswith("normal-") else "shared" if case in {"disconnect","replacement"} else "after"
                # The "-shared" A/B ID is the output delivery member's declared selector
                # (`vllm_output_delivery_sensor.SELECTOR`, 2026-12-08); only A and B are tracked.
                rid="byul-req12-"+token+"-"+group;session="byul-req12-"+token+"-"+case
                body={"model":ctx.api_model,"prompt":"hello","max_tokens":8 if case=="disconnect" else 1,"temperature":0,
                    "stream":case=="disconnect","session_id":session}
                try:
                    if ctx._termination_prepared['profile']=='vllm-native-lifecycle-metadata/28':
                        from guard.collectors.lifecycle import request_header_fingerprint
                        request_identity=request_header_fingerprint(self.cfg['prepared'],ctx._termination_prepared,rid)
                    else:request_identity=sha256_hex(rid.encode())
                except ValueError:
                    request_identity=None;summary['diagnostic_codes'].append('REQUEST_ATTEMPT_BINDING_KEY_UNAVAILABLE')
                row={"case_id":"req12-"+case,"external_request_sha256":request_identity,"auxiliary_session_sha256":sha256_hex(session.encode()),
                    "request_body_sha256":sha256_hex(canonical_json(body)),"attempted":False,"normal_shape_verified":False,
                    "expected_client_close":False,"outcome":None,"response_body_sha256":None,"capture_complete":False,
                    "started_at":None,"finished_at":None,"policy_window_verified":False}
                summary["trials"].append(row);bycase[case]=row
                if request_identity is None:continue
                try:
                    now=utcnow()
                    if not start<=now<=end:raise ValueError
                    request={"id":row["case_id"],"method":"POST","mode":"sse" if case=="disconnect" else "json",
                        "url":ctx.engine_url+"/v1/completions","headers":{"X-Request-Id":rid},"body":body}
                    if ctx._termination_prepared['profile']=='vllm-native-lifecycle-metadata/28':
                        binding_hashes[row['case_id']]=request_identity
                    if case=="disconnect":request["read_profile"]={"profile":"slow-reader-v1","chunk_bytes":1,"interval_ms":1,"close_after_reads":1}
                    row.update(attempted=True,started_at=now.isoformat())
                    response,=ctx.cprobe("kubernetes-probe",[request],ctx.timeout)
                    row.update(outcome=response["outcome"],response_body_sha256=response.get("body_sha256"),capture_complete=response.get("capture_complete") is True)
                    if case=="disconnect":
                        row["expected_client_close"]=any(r.get("id")==row["case_id"] and r.get("expected_client_close") is True for r in ctx.cprobe.report()["requests"])
                        if not row["expected_client_close"]:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_CLIENT_CLOSE_UNVERIFIED")
                    elif (response["outcome"]==200 and response.get("capture_complete") is True and response.get("eof") is True
                            and response.get("utf8_valid") is True and type(response.get("body")) is str):
                        value=strict_json(response["body"].encode(),limit=128*1024)
                        row["normal_shape_verified"]=(type(value) is dict and value.get("model")==ctx.api_model and type(value.get("choices")) is list
                            and 1<=len(value["choices"])<=8 and all(type(c) is dict and type(c.get("text")) is str for c in value["choices"]))
                    if case!="disconnect" and not row["normal_shape_verified"]:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_NORMAL_CONTROL_UNVERIFIED")
                except Exception:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_PROBE_UNAVAILABLE")
                finally:
                    if row["attempted"]:row["finished_at"]=utcnow().isoformat()
                    row["policy_window_verified"]=bool(row["started_at"] and start<=_time(row["started_at"])<=_time(row["finished_at"])<=end)
                    if row["attempted"] and not row["policy_window_verified"]:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_POLICY_WINDOW_UNVERIFIED")
        except Exception:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_NATIVE_PREFLIGHT_UNAVAILABLE")
        finally:
            if reader is not None and shared:
                import time
                from . import shared_session
                time.sleep(shared_session.CHECKPOINT_SETTLE_SECONDS)
            if reader is not None:
                if shared:
                    sealed=False  # The last shared-session member seals it (decision A).
                else:
                    try:sealed=reader.seal_session()["sealed"]
                    except Exception:sealed=False
                    if not sealed:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_SEAL_UNVERIFIED")
                try:
                    engine=reader.binding["engine"]
                    packet=capture_session(reader,target,container=engine["container"],image=engine["image"],prepared=ctx._termination_prepared,
                        owner_identity=reader.owner_identity,read_file=reader.read_file,image_check=reader.image_check,checkpoint=shared,
                        rolling=shared and sglang)
                except Exception:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_CAPTURE_UNAVAILABLE")
                sensor_overlay_target.recheck(overlay,ctx.target,ctx.cprobe,summary)
                summary["native"]={"sealed":sealed,"session_sha256":sha256_hex(ctx._termination_prepared["session"].encode()),
                    "recorded_files_covered":bool(packet and packet["recorded_files_covered"]),"transport":reader.report(),
                    "capture_sha256":[r["capture"]["provenance"]["capture_sha256"] for r in packet["recordings"] if r["capture"]] if packet else [],
                    # Why a recording was unread or left uncovered; a record only, never a verdict or gap input.
                    "recordings":[{"pid":r.get("pid"),"start_ticks":r.get("start_ticks"),"captured":r.get("capture") is not None,
                        "image_digest_verified":bool(r.get("capture") and r["capture"].get("image_digest_verified") is True),
                        "diagnostic_codes":list(r.get("diagnostic_codes") or []),
                        "capture_failure_code":r.get("capture_failure_code")}
                        for r in packet["recordings"]] if packet else []}
        # SGLang stock overlay (/2, 2026-12-18): its own rows, the same projection keys.
        projected=(sglang_attempts.project_attempts(packet,summary["trials"]) if sglang
            else project_attempts(packet,summary["trials"],binding_hashes=binding_hashes));summary["native_projection"]=projected
        if shared:
            summary["native"]=summary["native"] and {**summary["native"],"closure_basis":"live_checkpoint"}
            if not shared_checkpoint_covered(packet,projected["match_rows"]):
                summary["diagnostic_codes"].append("REQUEST_ATTEMPT_CHECKPOINT_COVERAGE_UNVERIFIED")
                # Cause only: the coverage code above is already the gap; these name why no own row anchored it.
                summary["diagnostic_codes"].extend(own_row_causes(projected,summary["trials"],
                    module=sglang_attempts.ASSIGNMENT_MODULE if sglang else None))
        summary["diagnostic_codes"].extend(projected["diagnostic_codes"]);summary["http_transport"]=ctx.cprobe.report()
        summary["diagnostic_codes"]=sorted(set(summary["diagnostic_codes"]))
        incomplete=bool(packet is None or not packet["recorded_files_covered"])
        gaps={"REQUEST_ATTEMPT_CLIENT_CLOSE_UNVERIFIED","REQUEST_ATTEMPT_NORMAL_CONTROL_UNVERIFIED","REQUEST_ATTEMPT_PROBE_UNAVAILABLE",
            "REQUEST_ATTEMPT_POLICY_WINDOW_UNVERIFIED","REQUEST_ATTEMPT_NATIVE_PREFLIGHT_UNAVAILABLE","REQUEST_ATTEMPT_SEAL_UNVERIFIED","REQUEST_ATTEMPT_CAPTURE_UNAVAILABLE",
            "REQUEST_ATTEMPT_OUTPUT_CAPTURE_INCOMPLETE","REQUEST_ATTEMPT_OUTPUT_LINK_UNAVAILABLE",
            "REQUEST_ATTEMPT_EVENT_BOUND_REACHED","REQUEST_ATTEMPT_INVOCATION_CAPTURE_INCOMPLETE","REQUEST_ATTEMPT_BODY_CALLBACK_UNAVAILABLE",
            "REQUEST_ATTEMPT_BINDING_KEY_UNAVAILABLE","REQUEST_ATTEMPT_CHECKPOINT_COVERAGE_UNVERIFIED",
            sensor_overlay_target.RECHECK_UNVERIFIED}
        ctx._termination_gap=bool(incomplete or gaps.intersection(summary["diagnostic_codes"]) or summary["http_transport"]["collection_gap"])
        ctx._termination_cleanup=list(summary["http_transport"]["cleanup_errors"])
        if reader is not None and reader.report().get("parent_cleanup_unverified"):
            ctx._termination_cleanup.append("REQUEST_ATTEMPT_PARENT_CLEANUP_UNVERIFIED");ctx._termination_gap=True
        values={"request_attempt_trials":summary["trials"],"request_attempt_native_bindings":projected["bindings"],
            "request_attempt_native_events":projected["events"],"request_attempt_conflict_candidates":projected["conflict_candidates"],
            "request_attempt_unbound_asgi_events":projected["unbound_asgi_events"],"native_attempt_binding_observed":projected["native_attempt_binding_observed"],
            "request_attempt_asgi_events":projected["asgi_events"],"asgi_invocation_binding_observed":projected["asgi_invocation_binding_observed"],
            "request_attempt_output_events":projected["output_events"],"request_attempt_output_links":projected["output_links"],
            "native_output_collector_binding_observed":projected["native_output_collector_binding_observed"],
            # Only the OUTPUT_DELIVERY projection sets it (2026-12-07); every other source leaves it false.
            "late_delivery_verified":projected.get("late_delivery_verified") is True,
            "automatic_retry_verified":False,"request_attempt_scope_complete":False}
        # REQ-12 activation_* from the original engine records (2026-12-04 user decision).
        values.update((sglang_attempts.project_activation if sglang else project_activation)(
            projected,summary["trials"],gap=bool(ctx._termination_gap)))
        summary["captured"]=packet is not None
        normal={"attempted":bool(bycase.get("normal-first",{}).get("attempted")),
            "succeeded":all(bycase.get(c,{}).get("normal_shape_verified") for c in CASES[:2]) if bycase else None,
            "detail":"Two explicit noncancelled requests share an external ID; no late delivery or worker reclaim proof."}
        challenges=attempt_challenges(getattr(getattr(ctx,"check",None),"challenge_steps",()),summary["trials"],captured=packet is not None)
        return {k:{"value":v,"collected":True} for k,v in values.items()},normal,challenges,summary
