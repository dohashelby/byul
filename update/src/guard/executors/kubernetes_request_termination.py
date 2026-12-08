"""LIF10 closed disconnect procedure and existing native session capture."""
from __future__ import annotations
from guard.collectors.file import load_bounded_json
from guard.configuration import RETRY_NONOCCURRENCE_OPTION, SHARED_LIFECYCLE_OPTION
from guard.executors.record_time import parse_record_time as _time
from guard.adapters.vllm_lifecycle_release_catalog import PROFILES as _RELEASE_ROW_PROFILES, CAMPAIGN_PROFILES as _RELEASE_CAMPAIGN_PROFILES
import re
import time
import uuid
from guard.adapters.vllm_request_termination import SCOPES, project_native
from guard.models import DataOrigin, ExecStatus, ORIGIN_STRENGTH, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesHTTP, TERMINATION_PROFILE,SGLANG_TERMINATION_PROFILE
from .http_common import Ctx, HttpCheckExecutor
from .kubernetes_lifecycle_capture import KubernetesLifecycleReader
from .lifecycle_session import capture_session
from . import sensor_overlay_target

PROFILE="kubernetes-request-termination-observation-v1"
POLICY_TYPES={"termination_environment_sha256":"str","termination_target_sha256":"str",
    "termination_validity_start":"str","termination_validity_end":"str","termination_max_delay_ms":"int",
    "termination_required_scopes":"list[str]"}
OBSERVATIONS={"termination_attempts":"list","termination_native_events":"list",
    "termination_deadline_conflict_candidates":"list","termination_required_scope_status":"list",
    "termination_binding_observed":"bool","termination_scope_complete":"bool","worker_gpu_release_verified":"bool"}


# activation_missing row of the cancel case the transport does not send (see `termination_challenges`).
CANCEL_MISSING="termination_cancel_case_not_sent"
# Final report boundaries: a failing transport/reader report after the requests were sent is a
# recorded collection gap, never an executor exception that drops the facts already projected.
HTTP_REPORT_UNAVAILABLE="TERMINATION_HTTP_REPORT_UNAVAILABLE"
READER_REPORT_UNAVAILABLE="TERMINATION_READER_REPORT_UNAVAILABLE"


def final_report(report,diagnostics,code,fallback):
    """Call a final `report()`; on failure record `code` and return `fallback` (no exception text)."""
    try:return report()
    except Exception:
        diagnostics.append(code);return fallback


def termination_challenges(steps,replies,*,captured):
    """LIF-10 challenge records in the pack's own step wording.

    1. "cancel and connection close, each": the connection close is the streaming client close
       after the first byte. The cancel stand-in decided on 2026-12-04 (a non-streaming client
       close during generation; vLLM has no cancel API and both take the http.disconnect path)
       is not admitted by the pinned Kubernetes termination transport, so it is not sent and
       the step is not attempted.
    2. Termination measurement: the close was applied and the engine records were read
       (incomplete records stay in activation_missing).
    3. Next request: the after request was sent and answered.
    """
    steps=tuple(steps or ())
    if len(steps)!=3:return []
    close=replies.get("disconnect",{});after=replies.get("after",{})
    closed=bool(close.get("attempted") and close.get("expected_client_close") is True)
    return [
        {"step":steps[0],"attempted":False,"observations":{"connection_close_applied":closed,"cancel_sent":False,
            "cancel_substitute":"non-streaming client close during generation (no engine cancel API; same disconnect path)",
            "diagnostic_code":"TERMINATION_CANCEL_TRANSPORT_UNAVAILABLE"}},
        {"step":steps[1],"attempted":bool(closed and captured),"observations":{"engine_records_read":bool(captured)}},
        {"step":steps[2],"attempted":bool(after.get("attempted") and after.get("outcome") is not None),
            "observations":{"case_id":"lif10-after"}},
    ]


def exit_own_rows(packet,anchor,request_sha256=None):
    """(earliest engine monotonic ns, recording indexes) of every original row of the disconnect request.

    The exit path (`lifecycle_checkpoint.exit_closed`) needs the END before the check's
    earliest own row: the disconnect row is late in the request, so the anchor is the
    earliest ASGI, selection, assignment or native-state row of this request (external,
    ASGI or native fingerprint), and every recording holding one is owned. Anything
    unreadable gives (None, set()) and no recording takes the exit path.
    """
    from guard.adapters.vllm_lifecycle_links import assignment
    try:
        native=anchor["native_request_sha256"];asgi=anchor["asgi_request_sha256"];source=anchor["recording"]
        external={v for v in (asgi,request_sha256) if type(v) is str}
        if type(native) is not str or not external or type(source) is not int or type(anchor["monotonic_ns"]) is not int:
            return None,set()
        stamps=[anchor["monotonic_ns"]];owned={source}
        for index,item in enumerate(packet["recordings"]):
            for row in (item.get("capture") or {}).get("records") or []:
                event=row.get("event");payload=row.get("payload") or {}
                selection=(payload.get("metadata") or {}).get("request_selection") or {} if event=="SELECTION" else {}
                pair=assignment(row) if event in ("NATIVE","SG_NATIVE") else None
                if ((event=="ASGI" and payload.get("request_sha256") in external)
                        or (event=="SELECTION" and (selection.get("asgi_request_sha256") in external
                                                    or selection.get("selected_request_id_sha256")==native))
                        or (pair is not None and pair[1]==native)
                        or (event=="NATIVE" and any(type(s) is dict and s.get("request_sha256")==native
                                                    for s in payload.get("requests") or []))):
                    stamps.append(row.get("monotonic_ns"));owned.add(index)
    except Exception:
        return None,set()
    if not all(type(s) is int for s in stamps):return None,set()
    return min(stamps),owned


def validate_declared_policy(values):
    """Validate the two operator-supplied values before per-run bindings exist."""
    if type(values) is dict:
        delay = values.get("termination_max_delay_ms")
        scopes = values.get("termination_required_scopes")
        if (type(delay) is int and 0 <= delay <= 300000 and type(scopes) is list
                and all(type(scope) is str and scope in SCOPES for scope in scopes) and len(set(scopes)) == len(scopes)):
            return
    raise ValueError("TERMINATION_POLICY_INVALID")


def normalize_policy(values):
    try:
        if type(values) is not dict or set(values)!=set(POLICY_TYPES):raise ValueError
        if any(type(values[k]) is not str or re.fullmatch(r"[0-9a-f]{64}",values[k]) is None
                for k in ("termination_environment_sha256","termination_target_sha256")):raise ValueError
        start,end=(_time(values[k]) for k in ("termination_validity_start","termination_validity_end"))
        validate_declared_policy(values)
        if not 0 < (end-start).total_seconds() <= 600:raise ValueError
        return start,end
    except (KeyError,TypeError,ValueError):raise ValueError("TERMINATION_POLICY_INVALID") from None


from .lifecycle_common_input_consumption import LifecycleCommonInputConsumer


class KubernetesRequestTerminationExecutor(LifecycleCommonInputConsumer, HttpCheckExecutor):
    name="request_termination";version="0.3.0"
    requires_roles=False;requires_route_scope=False;functional_via="engine"
    check_id="LIF-10";collection_profile=PROFILE;policy_prefix="termination"
    policy_normalizer=staticmethod(normalize_policy);transport_profile=TERMINATION_PROFILE
    supported_native_profiles=frozenset({"vllm-native-lifecycle-metadata/8","vllm-native-lifecycle-metadata/37","vllm-native-lifecycle-metadata/38","vllm-native-lifecycle-metadata/9","vllm-native-lifecycle-metadata/23","vllm-native-lifecycle-metadata/25","vllm-native-lifecycle-metadata/28","sglang-native-lifecycle-metadata/1"})|_RELEASE_ROW_PROFILES|_RELEASE_CAMPAIGN_PROFILES
    configuration_keys=frozenset({'target','prepared','retry_scope','kubectl_binary','max_duration_seconds','node_image_verification',SHARED_LIFECYCLE_OPTION})
    # `prepared` names the side's own lifecycle-prepared folder (run identity, 14th run LIF-10
    # NOT_COMPARABLE). Only its declaration is a condition: the path held nothing else, and the
    # manifest profile is the version's own sensor pin row (per-version data), not an operator condition.
    comparison_location_settings=frozenset({"prepared"})

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target_sha256=expected_target_sha256

    def validate_policy(self,check,values):
        consumer=self._consumer(check)
        if consumer is not self:return consumer.validate_policy(check,values)
        if check.id!=self.check_id or getattr(check,"collection_profile",None)!=self.collection_profile:
            raise ValueError("TERMINATION_PROFILE_UNSUPPORTED")
        self.policy_normalizer(values)

    def prepared_retry_records(self, check, env, values, *, expected_target_sha256=None):
        if type(self) is not KubernetesRequestTerminationExecutor or check.id != 'LIF-12':
            raise ValueError('RETRY_PROFILE_UNSUPPORTED')
        consumer = self._consumer(check)
        if RETRY_NONOCCURRENCE_OPTION in self.cfg:
            # The engine path reads no retry record files; only its policy is checked here.
            consumer.validate_policy(check, values)
            return
        consumer.prepared_retry_records(check, env, values, expected_target_sha256=expected_target_sha256)

    def prepared_recording(self, *, expected_sha256=None):
        """Read the installed-sensor inputs without contacting the target."""
        from guard.collectors.lifecycle import load_prepared

        try:
            options = {"expected_sha256": expected_sha256} if expected_sha256 is not None else {}
            prepared = load_prepared(self.cfg["prepared"], **options)
            if prepared["profile"] not in self.supported_native_profiles:
                raise ValueError
        except (KeyError, OSError, RuntimeError, TypeError, ValueError):
            raise ValueError("TERMINATION_PREPARED_UNAVAILABLE") from None
        return prepared

    def _consumer(self,check):
        # Only the public dispatcher selects consumers; subclasses never redispatch.
        if type(self) is not KubernetesRequestTerminationExecutor:return self
        from .kubernetes_retry_records import KubernetesRetryRecordExecutor
        from .retry_record_contract import PROFILE as RETRY_PROFILE
        from .kubernetes_request_attempts import KubernetesRequestAttemptsExecutor,PROFILE as ATTEMPT_PROFILE
        branches={('LIF-10',PROFILE):None,('LIF-12',RETRY_PROFILE):KubernetesRetryRecordExecutor,
            ('REQ-12',ATTEMPT_PROFILE):KubernetesRequestAttemptsExecutor}
        key=(check.id,getattr(check,'collection_profile',None))
        if key not in branches:
            # Preserve the established retry consumer's public rejection code.
            if check.id=='LIF-12':raise ValueError('RETRY_PROFILE_UNSUPPORTED')
            raise ValueError('TERMINATION_PROFILE_UNSUPPORTED')
        implementation=branches[key]
        if check.id=="LIF-12" and RETRY_NONOCCURRENCE_OPTION in self.cfg:
            from .kubernetes_retry_nonoccurrence import KubernetesRetryNonoccurrenceExecutor
            implementation=KubernetesRetryNonoccurrenceExecutor
        if implementation is None:return self
        return implementation(self.common_input_config(),runner=self.runner,environ=self._environ,
            expected_target_sha256=self.expected_target_sha256)

    def run(self,check,env,policy_values,adapter,workdir,*,expected_prepared_sha256=None):
        consumer=self._consumer(check)
        if consumer is not self:return consumer.run(check,env,policy_values,adapter,workdir)
        self.validate_policy(check,policy_values)
        try:
            if set(self.cfg)-self.configuration_keys or adapter is None or self.cfg.get('node_image_verification')not in (None,'local-containerd-v1'):raise ValueError
            if 'retry_scope' in self.cfg and (type(self.cfg['retry_scope']) is not str or not self.cfg['retry_scope']):raise ValueError
            if any(type(v) is not str or not v for v in (env.model.id,env.model.revision)):raise ValueError
            target=load_bounded_json(self.cfg["target"])
            digest=sha256_hex(canonical_json(target))
            if (digest!=policy_values[self.policy_prefix+"_target_sha256"] or env.ref().sha256!=policy_values[self.policy_prefix+"_environment_sha256"]
                    or self.expected_target_sha256 is not None and self.expected_target_sha256!=digest):raise ValueError
            prepared=self.prepared_recording(expected_sha256=expected_prepared_sha256)
            start,end=self.policy_normalizer(policy_values)
            if not start<=utcnow()<=end:raise ValueError
        except (KeyError,ValueError,TypeError,OSError,RuntimeError):raise ValueError("TERMINATION_CONFIGURATION_INVALID") from None
        selected_transport=SGLANG_TERMINATION_PROFILE if prepared["profile"]=="sglang-native-lifecycle-metadata/1"else self.transport_profile
        transport=KubernetesHTTP(target,env,duration=self.cfg.get("max_duration_seconds",120),runner=self.runner,
            binary=self.cfg.get("kubectl_binary","kubectl"),profile=selected_transport)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,
            allow_mutating=False,keys={"none":None},secrets=[],cprobe=transport,workdir=workdir,started=utcnow(),
            http_probe_profile=selected_transport)
        ctx._termination_prepared=prepared
        return self._finish(ctx)

    def collect(self,ctx):
        start,end=normalize_policy(ctx.policy_values)
        shared=self.cfg.get(SHARED_LIFECYCLE_OPTION) is True
        summary={"profile":PROFILE,"attempts":[],"native":None,"diagnostic_codes":[],
            "fixture":{"profile":PROFILE},"scope":"one selected client disconnect; controller/worker/ref claims remain separate",
            "worker_gpu_release_verified":False,"whole_scope_complete":False}
        native_target={"schema":"guard-kubernetes-lifecycle-target/1","lab":ctx.target["lab"],
            "run_id":ctx.cprobe.binding["run_id"],"environment_ref":ctx.env.ref().model_dump(mode="json"),
            "kubernetes":{"context":ctx.cprobe.binding["context"],"engine":ctx.cprobe.binding["engine"]}}
        reader=None;packet=None;replies={};token=uuid.uuid4().hex
        request_sha=None;request_hmac=None;sealed=False;seal_attempted=False
        modern=ctx._termination_prepared["profile"] in {"vllm-native-lifecycle-metadata/23","vllm-native-lifecycle-metadata/38","vllm-native-lifecycle-metadata/28","sglang-native-lifecycle-metadata/1"} or ctx._termination_prepared["profile"] in _RELEASE_CAMPAIGN_PROFILES
        overlay=None
        try:
            # A stock target reads its sensor records only under its exact declared overlay (2026-12-03 D1).
            overlay=sensor_overlay_target.for_reader(ctx.target,ctx.cprobe,summary)
            reader=KubernetesLifecycleReader(native_target,ctx.env,ctx._termination_prepared,
                runner=self.runner,binary=self.cfg.get("kubectl_binary","kubectl"),duration=self.cfg.get("max_duration_seconds",120),node_image_verification=self.cfg.get("node_image_verification"),
                overlay_qualification=overlay)
            reader.snapshot()
            for slot in ("before","disconnect","after"):
                if modern and slot=="after" and replies.get("disconnect",{}).get("attempted"):
                    # Keep the engine idle for the declared observation window.
                    # Seal the snapshot before a control request can lazily clear
                    # the canceled request's worker slot. Native clock receipts,
                    # not this controller wait, determine the policy deadline.
                    window=ctx.policy_values["termination_max_delay_ms"]/1000
                    summary["post_disconnect_observation_wait_ms"]=ctx.policy_values["termination_max_delay_ms"]
                    time.sleep(window);seal_attempted=True
                    if not shared:
                        try:sealed=reader.seal_session()["sealed"]
                        except Exception:sealed=False
                if slot=="disconnect" and not replies.get("before",{}).get("normal_shape_verified"):continue
                rid="byul-lif10-"+token+"-"+slot
                body={"model":ctx.api_model,"prompt":"hello","max_tokens":8 if slot=="disconnect" else 1,
                    "temperature":0,"stream":slot=="disconnect"}
                try:
                    if ctx._termination_prepared['profile']=='vllm-native-lifecycle-metadata/28':
                        from guard.collectors.lifecycle import request_header_fingerprint
                        request_identity=request_header_fingerprint(self.cfg['prepared'],ctx._termination_prepared,rid)
                    else:request_identity=sha256_hex(rid.encode())
                except ValueError:
                    request_identity=None;summary['diagnostic_codes'].append('TERMINATION_REQUEST_BINDING_KEY_UNAVAILABLE')
                row={"case_id":"lif10-"+slot,"request_id_sha256":request_identity,
                    "request_body_sha256":sha256_hex(canonical_json(body)),"attempted":False,"started_at":None,
                    "finished_at":None,"outcome":None,"normal_shape_verified":False,"expected_client_close":False,
                    "capture_complete":False,"policy_window_verified":False}
                summary["attempts"].append(row);replies[slot]=row
                if request_identity is None:continue
                try:
                    now=utcnow()
                    if not start<=now<=end:raise ValueError
                    request={"id":row["case_id"],"method":"POST","mode":"sse" if slot=="disconnect" else "json",
                        "url":ctx.engine_url+"/v1/completions","headers":{"X-Request-Id":rid},"body":body}
                    if slot=="disconnect":request["read_profile"]={"profile":"slow-reader-v1","chunk_bytes":1,"interval_ms":1,"close_after_reads":1}
                    row.update(attempted=True,started_at=now.isoformat())
                    if slot=="disconnect":
                        request_sha=row["request_id_sha256"]
                        if ctx._termination_prepared['profile']=='vllm-native-lifecycle-metadata/28':
                            request_hmac=request_identity
                    response,=ctx.cprobe("kubernetes-probe",[request],ctx.timeout)
                    row.update(outcome=response["outcome"],capture_complete=response.get("capture_complete") is True)
                    if slot=="disconnect":
                        request_sha=row["request_id_sha256"]
                        row["expected_client_close"]=any(r.get("id")==row["case_id"] and r.get("expected_client_close") is True
                            for r in ctx.cprobe.report()["requests"])
                        if not row["expected_client_close"]:summary["diagnostic_codes"].append("TERMINATION_CLIENT_CLOSE_UNVERIFIED")
                    elif (response["outcome"]==200 and response.get("capture_complete") is True and response.get("eof") is True
                            and response.get("utf8_valid") is True and type(response.get("body")) is str):
                        value=strict_json(response["body"].encode(),limit=128*1024)
                        row["normal_shape_verified"]=(type(value) is dict and value.get("model")==ctx.api_model
                            and type(value.get("choices")) is list and 1<=len(value["choices"])<=8
                            and all(type(c) is dict and type(c.get("text")) is str for c in value["choices"]))
                    if slot!="disconnect" and not row["normal_shape_verified"]:summary["diagnostic_codes"].append("TERMINATION_NORMAL_CONTROL_UNVERIFIED")
                except Exception:summary["diagnostic_codes"].append("TERMINATION_PROBE_UNAVAILABLE")
                finally:
                    if row["attempted"]:row["finished_at"]=utcnow().isoformat()
                    row["policy_window_verified"]=bool(row["started_at"] and start<=_time(row["started_at"])<=_time(row["finished_at"])<=end)
                    if row["attempted"] and not row["policy_window_verified"]:summary["diagnostic_codes"].append("TERMINATION_POLICY_WINDOW_UNVERIFIED")
        except Exception:summary["diagnostic_codes"].append("TERMINATION_NATIVE_PREFLIGHT_UNAVAILABLE")
        finally:
            if reader is not None and shared:
                from . import shared_session
                time.sleep(shared_session.CHECKPOINT_SETTLE_SECONDS)
            if reader is not None:
                if not seal_attempted and not shared:
                    seal_attempted=True
                    try:sealed=reader.seal_session()["sealed"]
                    except Exception:sealed=False
                if not sealed and not shared:summary["diagnostic_codes"].append("TERMINATION_SESSION_SEAL_UNVERIFIED")
                try:
                    engine=reader.binding["engine"]
                    packet=capture_session(reader,native_target,container=engine["container"],image=engine["image"],
                        prepared=ctx._termination_prepared,owner_identity=reader.owner_identity,read_file=reader.read_file,image_check=reader.image_check,checkpoint=shared)
                except Exception:summary["diagnostic_codes"].append("TERMINATION_NATIVE_CAPTURE_UNAVAILABLE")
                sensor_overlay_target.recheck(overlay,ctx.target,ctx.cprobe,summary)
                native_transport=final_report(reader.report,summary["diagnostic_codes"],READER_REPORT_UNAVAILABLE,
                    {"collection_gap":True,"report_unavailable":True})
                summary["native"]={"closure_basis":"live_checkpoint" if shared else "seal","session_sha256":sha256_hex(ctx._termination_prepared["session"].encode()),"sealed":sealed,
                    "recorded_files_covered":bool(packet and packet["recorded_files_covered"]),
                    "live_census_stable":bool(packet and packet["live_census_stable"]),"transport":native_transport,
                    "recordings":[{"pid":r["pid"],"start_ticks":r["start_ticks"],"captured":r["capture"] is not None,
                        "capture_sha256":r["capture"]["provenance"]["capture_sha256"] if r["capture"] else None,
                        "image_digest_verified":r["capture"]["image_digest_verified"] if r["capture"] else False,
                        # Why a recording was unread or unmatched; a record only, never a verdict input.
                        "diagnostic_codes":list(r.get("diagnostic_codes") or []),
                        "capture_failure_code":r.get("capture_failure_code")}
                        for r in packet["recordings"]] if packet else []}
        if shared and (ctx._termination_prepared["profile"]=="vllm-native-lifecycle-metadata/38"
                       or ctx._termination_prepared["profile"] in _RELEASE_CAMPAIGN_PROFILES):
            # Shared session (decision A): live checkpoint coverage instead of a seal.
            from guard.adapters.vllm_termination_projection import project_checkpoint
            projected=project_checkpoint(packet,request_sha,ctx.policy_values["termination_max_delay_ms"],ctx.policy_values["termination_required_scopes"])
            if (packet is not None and projected.get("binding_observed") is False
                    and projected.get("diagnostic_codes")==["TERMINATION_UNIQUE_NATIVE_DISCONNECT_BINDING_UNAVAILABLE"]):
                # No unique request binding: the projection stops before its coverage step. The
                # session is still judged under the checkpoint-only rule the legacy shared branch
                # applies without an anchor (no recording takes the exit path). A complete session
                # with no binding is then a recorded evidence gap (`unique_request_invocation`
                # stays in activation_missing), not an incomplete collection. Only when the
                # request-path sensor is shown installed (a verified MODULE row of the assignment
                # module): without it the missing binding is our install defect (14th run: a
                # competing import Finder took the module), an execution failure that stays ABORTED.
                from . import shared_session
                from guard.adapters import vllm_request_attempts as attempts_adapter
                installed=any(type(m) is dict and m.get("module")==attempts_adapter.ASSIGNMENT_MODULE
                              for m in attempts_adapter.source_modules(packet)["verified"])
                projected["request_path_module_verified"]=installed
                if not installed:summary["diagnostic_codes"].append("TERMINATION_ASSIGNMENT_MODULE_UNVERIFIED")
                projected["checkpoint_coverage_verified"]=bool(installed and shared_session.covered(packet))
                projected["checkpoint_coverage_basis"]="session_checkpoint_without_request_binding"
            if projected.get("checkpoint_coverage_verified") is not True:summary["diagnostic_codes"].append("TERMINATION_CHECKPOINT_COVERAGE_UNVERIFIED")
        elif shared:
            # Legacy rows (/37 carries /25): same projection, closed by the generic checkpoint coverage.
            from . import shared_session
            projected=project_native(packet,request_sha,ctx.policy_values["termination_max_delay_ms"],ctx.policy_values["termination_required_scopes"],request_hmac=request_hmac)
            # A recording closed by its process exit before this request's earliest own row (not
            # the later disconnect row), and holding none of its rows, counts only under
            # `exit_closed` (2026-12-04).
            anchor=projected.get("anchor") if type(projected.get("anchor")) is dict else {}
            stamp,owned=exit_own_rows(packet,anchor,request_sha)
            owned=owned|{r.get("recording") for r in projected.get("events",[]) if type(r) is dict and "recording" in r}
            projected["checkpoint_coverage_verified"]=shared_session.covered(packet,exit_anchor=stamp,owned=owned)
            if not projected["checkpoint_coverage_verified"]:summary["diagnostic_codes"].append("TERMINATION_CHECKPOINT_COVERAGE_UNVERIFIED")
        else:
            projected=project_native(packet,request_sha,ctx.policy_values["termination_max_delay_ms"],ctx.policy_values["termination_required_scopes"],request_hmac=request_hmac)
        summary["native_projection"]=projected;summary["diagnostic_codes"].extend(projected["diagnostic_codes"])
        summary["http_transport"]=final_report(ctx.cprobe.report,summary["diagnostic_codes"],HTTP_REPORT_UNAVAILABLE,
            {"collection_gap":True,"cleanup_errors":[HTTP_REPORT_UNAVAILABLE]})
        # None: the reader's final report failed, so its parent cleanup is not shown.
        parent_report=(final_report(reader.report,summary["diagnostic_codes"],READER_REPORT_UNAVAILABLE,None)
                       if reader is not None else {})
        summary["diagnostic_codes"]=list(dict.fromkeys(summary["diagnostic_codes"]))
        # Missing actual resource proof is UNKNOWN, not a transport execution failure.
        gaps={"TERMINATION_NATIVE_PREFLIGHT_UNAVAILABLE","TERMINATION_PROBE_UNAVAILABLE","TERMINATION_SESSION_SEAL_UNVERIFIED",
            "TERMINATION_NATIVE_CAPTURE_UNAVAILABLE","TERMINATION_POLICY_WINDOW_UNVERIFIED","TERMINATION_CLIENT_CLOSE_UNVERIFIED",
            "TERMINATION_NORMAL_CONTROL_UNVERIFIED","TERMINATION_NATIVE_COVERAGE_UNVERIFIED",
            "TERMINATION_NATIVE_PACKET_UNAVAILABLE","TERMINATION_EVENT_BOUND_REACHED",
            "TERMINATION_NATIVE_PROCESS_BINDING_UNVERIFIED","TERMINATION_REQUEST_BINDING_KEY_UNAVAILABLE","TERMINATION_CHECKPOINT_COVERAGE_UNVERIFIED",
            sensor_overlay_target.RECHECK_UNVERIFIED,HTTP_REPORT_UNAVAILABLE,READER_REPORT_UNAVAILABLE}
        ctx._termination_gap=bool(gaps.intersection(summary["diagnostic_codes"]) or summary["http_transport"]["collection_gap"])
        ctx._termination_cleanup=list(summary["http_transport"]["cleanup_errors"])
        if parent_report is None:
            ctx._termination_cleanup.append(READER_REPORT_UNAVAILABLE);ctx._termination_gap=True
        elif parent_report.get("parent_cleanup_unverified"):
            ctx._termination_cleanup.append("TERMINATION_NATIVE_PARENT_CLEANUP_UNVERIFIED");ctx._termination_gap=True
        values={"termination_attempts":summary["attempts"],"termination_native_events":projected["events"],
            "termination_deadline_conflict_candidates":projected["deadline_conflict_candidates"],
            "termination_required_scope_status":projected["scope_status"],"termination_binding_observed":projected["binding_observed"],
            "termination_scope_complete":False,"worker_gpu_release_verified":False}
        closed=sealed or shared and projected.get("checkpoint_coverage_verified") is True
        case_complete=bool(closed and replies.get("before",{}).get("normal_shape_verified")and replies.get("after",{}).get("normal_shape_verified")and replies.get("disconnect",{}).get("expected_client_close")and all(r.get("policy_window_verified")for r in summary["attempts"])and not summary["http_transport"]["collection_gap"])
        full=bool(modern and case_complete and projected["whole_scope_complete"])
        values.update(termination_scope_complete=full,worker_gpu_release_verified=bool(full and projected["worker_gpu_release_verified"]),
            activation_steps=projected.get("activation_steps",projected["scope_status"]),
            activation_violations=projected.get("activation_violations",[])if case_complete else[],
            activation_missing=projected.get("activation_missing",["legacy_native_full_resource_evidence"])+([]if case_complete else["termination_procedure_incomplete"]),activation_scope_complete=bool(modern and case_complete and projected.get('activation_scope_complete',False)))
        # The cancel case (2026-12-04 decision: a non-streaming client close during generation stands
        # for "cancel", the engine having no cancel API) is not admitted by the pinned Kubernetes
        # termination transport (before/disconnect/after only), so it is not sent and stays missing.
        values["activation_missing"]=values["activation_missing"]+[CANCEL_MISSING]
        values["activation_scope_complete"]=False
        summary["whole_scope_complete"]=full;summary["worker_gpu_release_verified"]=values["worker_gpu_release_verified"]
        observations={k:{"value":v,"collected":True} for k,v in values.items()}
        normal={"attempted":bool(replies.get("before",{}).get("attempted")),
            "succeeded":bool(replies.get("before",{}).get("normal_shape_verified")) if "before" in replies else None,
            "detail":"Selected alias normal JSON shape only; native termination and reclaim remain separate."}
        challenges=termination_challenges(getattr(getattr(ctx,"check",None),"challenge_steps",()),replies,captured=packet is not None)
        return observations,normal,challenges,summary

    def _finish(self,ctx):
        draft=super()._finish(ctx)
        ceiling=DataOrigin.EXAMPLE if self.runner is not None or ctx.env.data_origin==DataOrigin.EXAMPLE or ctx.target["lab"] else DataOrigin.DECLARED
        draft.data_origin=min(draft.data_origin,ceiling,key=lambda value:ORIGIN_STRENGTH[value])
        if ctx._termination_gap:
            draft.status=ExecStatus.ABORTED
            draft.abort_reason=draft.abort_reason or "TERMINATION_OBSERVATION_INCOMPLETE"
        draft.cleanup_errors.extend(ctx._termination_cleanup)
        return draft
