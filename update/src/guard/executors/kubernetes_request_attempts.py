"""REQ12 procedure through the existing request_termination Kubernetes plugin."""
from __future__ import annotations
import re
import uuid
from guard.adapters.engine_profiles import require_transport
from guard.adapters.vllm_request_attempts import project_attempts
from guard.adapters import vllm_attempt_sensor as attempt_sensor
from guard.adapters import vllm_lifecycle_release_sensor as release_sensor
from guard.adapters import vllm_request_output_sensor as output_sensor
from guard.collectors.file import load_bounded_json
from guard.models import canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_ATTEMPTS_PROFILE, _validate as validate_request_target
from .kubernetes_request_termination import KubernetesRequestTerminationExecutor,_time
from .kubernetes_lifecycle_capture import KubernetesLifecycleReader
from .lifecycle_session import capture_session

PROFILE="kubernetes-request-attempt-observation-v1"
POLICY_TYPES={"attempt_environment_sha256":"str","attempt_target_sha256":"str","attempt_validity_start":"str","attempt_validity_end":"str"}
OBSERVATIONS={"request_attempt_trials":"list","request_attempt_native_bindings":"list","request_attempt_native_events":"list",
    "request_attempt_conflict_candidates":"list","request_attempt_unbound_asgi_events":"list","native_attempt_binding_observed":"bool",
    "late_delivery_verified":"bool","automatic_retry_verified":"bool","request_attempt_scope_complete":"bool",
    "request_attempt_asgi_events":"list","asgi_invocation_binding_observed":"bool",
    "request_attempt_output_events":"list","request_attempt_output_links":"list","native_output_collector_binding_observed":"bool"}
NORMAL_CASES = ("normal-first", "normal-repeat")
CASES=(*NORMAL_CASES,"disconnect","replacement","after")
NORMAL_ONLY_OPTION = "request_attempts_normal_only"
NORMAL_NATIVE_GAP = "REQUEST_ATTEMPT_NORMAL_SCHEDULER_BINDING_UNVERIFIED"
NORMAL_NATIVE_PROFILES = frozenset({release_sensor.PROFILE, attempt_sensor.PROFILE})
NORMAL_CONFIGURATION_KEYS = frozenset({NORMAL_ONLY_OPTION, "target", "prepared", "kubectl_binary", "max_duration_seconds"})

def normalize_policy(values):
    try:
        if type(values) is not dict or set(values)!=set(POLICY_TYPES):raise ValueError
        if any(type(values[k]) is not str or re.fullmatch(r"[0-9a-f]{64}",values[k]) is None
            for k in ("attempt_environment_sha256","attempt_target_sha256")):raise ValueError
        start,end=(_time(values[k]) for k in ("attempt_validity_start","attempt_validity_end"))
        if not 0<(end-start).total_seconds()<=600:raise ValueError
        return start,end
    except (KeyError,TypeError,ValueError):raise ValueError("REQUEST_ATTEMPT_POLICY_INVALID") from None


def _lifecycle_target(target, env, binding):
    return {"schema": "guard-kubernetes-lifecycle-target/1", "lab": target["lab"],
            "run_id": binding["run_id"], "environment_ref": env.ref().model_dump(mode="json"),
            "kubernetes": {"context": binding["context"], "engine": binding["engine"]}}


def _normal_scheduler_receipts(packet, projected):
    # An opaque native ID can join a scheduler event only within a verified owner and clock domain.
    domains = {}
    for index, recording in enumerate(packet["recordings"] if packet else ()):
        capture = recording["capture"]
        if (capture and capture["process_context_verified"] and recording["session_owner_match"]
                and recording["listed_file_identity_match"]):
            context = capture["records"][0]["payload"]["context"]
            domains[index] = (capture["provenance"]["owner"], context["boot_sha256"],
                              context["pid_namespace"], context["time_namespace"], context["time_offsets_sha256"])
    bindings = {binding["case_id"]: binding for binding in projected["bindings"] if binding["recording"] in domains}
    receipts = {}
    for event in projected["events"]:
        event_domain = domains.get(event["recording"])
        if event_domain is not None and event["point"].startswith("Scheduler.") and len(event["candidate_case_ids"]) == 1:
            case_id, = event["candidate_case_ids"]
            binding = bindings.get(case_id)
            if binding is not None and case_id not in receipts and domains[binding["recording"]] == event_domain:
                receipt = _normal_scheduler_source_receipt(packet, (binding, event))
                if receipt is not None:
                    receipts[case_id] = receipt
    return receipts


def _normal_scheduler_source_receipt(packet, match):
    receipt = {}
    clocks = []
    for role, row in zip(("request_assignment", "scheduler_event"), match):
        capture = packet["recordings"][row["recording"]]["capture"]
        provenance = capture["provenance"]
        summary = capture.get("summary", {})
        digest = provenance.get("capture_sha256")
        seq = row["seq"]
        if (provenance.get("owner_binding_verified") is not True or type(digest) is not str
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None or type(seq) is not int or seq <= 0
                or summary.get("incomplete_final_row") is not False or summary.get("discarded_tail_bytes") != 0):
            return None
        records = capture["records"]
        if seq >= len(records) or records[seq].get("seq") != seq:
            return None
        clock = records[seq].get("monotonic_ns")
        if type(clock) is not int or clock < 0:
            return None
        clocks.append(clock)
        receipt[role] = {"recording_sha256": digest, "event_seq": seq}
    assignment, scheduler = match
    order_from_one_recording = (assignment["recording"] == scheduler["recording"]
                                 and assignment["seq"] < scheduler["seq"])
    if clocks[0] < clocks[1] or (clocks[0] == clocks[1] and order_from_one_recording):
        return receipt
    return None


class KubernetesRequestAttemptsExecutor(KubernetesRequestTerminationExecutor):
    version="0.3.0";check_id="REQ-12";collection_profile=PROFILE;policy_prefix="attempt"
    policy_normalizer=staticmethod(normalize_policy);transport_profile=REQUEST_ATTEMPTS_PROFILE
    supported_native_profiles=KubernetesRequestTerminationExecutor.supported_native_profiles|{attempt_sensor.PROFILE,output_sensor.PROFILE}
    configuration_keys = KubernetesRequestTerminationExecutor.configuration_keys | {NORMAL_ONLY_OPTION}

    def __init__(self, cfg, **kwargs):
        super().__init__(cfg, **kwargs)
        if self.cfg.get(NORMAL_ONLY_OPTION) is True:
            self.supported_native_profiles = NORMAL_NATIVE_PROFILES

    def _normal_only(self):
        if NORMAL_ONLY_OPTION not in self.cfg:
            return False
        if (self.cfg[NORMAL_ONLY_OPTION] is not True or set(self.cfg) - NORMAL_CONFIGURATION_KEYS
                or self.b_common_inputs is not None):
            raise ValueError("REQUEST_ATTEMPT_NORMAL_ONLY_CONFIGURATION_INVALID")
        return True

    def validate_policy(self, check, values):
        self._normal_only()
        super().validate_policy(check, values)

    def _normal_inputs(self, env, values, target, prepared, *, expected_target_sha256=None, checked_at=None):
        start, end = normalize_policy(values)
        observed_at = utcnow() if checked_at is None else checked_at
        target_sha256 = sha256_hex(canonical_json(target))
        expected = (self.expected_target_sha256, expected_target_sha256)
        if (type(target) is not dict or target.get("lab") is not False
                or target.get("schema") != "guard-kubernetes-request-binding-target/1"
                or not env.hash_ok() or target.get("environment_ref") != env.ref().model_dump(mode="json")
                or values["attempt_environment_sha256"] != env.ref().sha256
                or values["attempt_target_sha256"] != target_sha256
                or any(pin is not None and pin != target_sha256 for pin in expected)
                or any(type(value) is not str or not value for value in (env.model.id, env.model.revision))
                or prepared.get("profile") not in NORMAL_NATIVE_PROFILES or not start <= observed_at <= end):
            raise ValueError("REQUEST_ATTEMPT_NORMAL_INPUTS_INVALID")
        require_transport(env.engine.name, env.engine.version, REQUEST_ATTEMPTS_PROFILE)
        binding, _ = validate_request_target(target, env)
        return _lifecycle_target(target, env, binding)

    def prepared_normal_attempts(self, check, env, values, *, expected_target_sha256=None, checked_at=None):
        """Verify local normal-mode inputs and transport settings without contacting the target."""
        from guard.collectors.lifecycle import load_prepared

        self.validate_policy(check, values)
        if not self._normal_only():
            raise ValueError("REQUEST_ATTEMPT_NORMAL_ONLY_CONFIGURATION_INVALID")
        try:
            target = load_bounded_json(self.cfg["target"])
            prepared = load_prepared(self.cfg["prepared"])
            self._normal_inputs(env, values, target, prepared, expected_target_sha256=expected_target_sha256,
                                checked_at=checked_at)

            def offline_runner(*args, **kwargs):
                raise RuntimeError("REQUEST_ATTEMPT_READINESS_IO_UNAVAILABLE")

            KubernetesHTTP(target, env, duration=self.cfg.get("max_duration_seconds", 120),
                binary=self.cfg.get("kubectl_binary", "kubectl"), runner=offline_runner, profile=REQUEST_ATTEMPTS_PROFILE)
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            raise ValueError("REQUEST_ATTEMPT_NORMAL_INPUTS_INVALID") from None

    def collect(self,ctx):
        normal_only = self._normal_only()
        start,end=normalize_policy(ctx.policy_values);token=uuid.uuid4().hex
        summary={"profile":PROFILE,"trials":[],"native":None,"diagnostic_codes":[],
            "fixture":{"profile":PROFILE},"whole_scope_complete":False,"late_delivery_verified":False,
            "scope":"explicit repeated external IDs; auxiliary session tags separate native selections, not native attempt IDs or automatic retry"}
        if normal_only:
            summary["fixture"]["scope"] = "normal-only"
            summary["scope"] = "Two ordinary completions sharing an external ID and a read-only native snapshot."
        target = _lifecycle_target(ctx.target, ctx.env, ctx.cprobe.binding)
        reader=None;packet=None;bycase={};sealed=False;binding_hashes={}
        snapshot_verified = False
        try:
            if normal_only:
                target = self._normal_inputs(ctx.env, ctx.policy_values, ctx.target, ctx._termination_prepared)
            reader=KubernetesLifecycleReader(target,ctx.env,ctx._termination_prepared,runner=self.runner,
                binary=self.cfg.get("kubectl_binary","kubectl"),duration=self.cfg.get("max_duration_seconds",120),
                **({"read_only": True, NORMAL_ONLY_OPTION: True} if normal_only else {}))
            reader.snapshot()
            snapshot_verified = True
            for case in NORMAL_CASES if normal_only else CASES:
                if case in {"disconnect","replacement"} and not all(bycase.get(c,{}).get("normal_shape_verified") for c in CASES[:2]):continue
                if case=="replacement" and not bycase.get("disconnect",{}).get("expected_client_close"):continue
                group="normal" if case.startswith("normal-") else "shared" if case in {"disconnect","replacement"} else "after"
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
            if reader is not None and (snapshot_verified or not normal_only):
                if not normal_only:
                    try:sealed=reader.seal_session()["sealed"]
                    except Exception:sealed=False
                    if not sealed:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_SEAL_UNVERIFIED")
                try:
                    engine=reader.binding["engine"]
                    packet=capture_session(reader,target,container=engine["container"],image=engine["image"],prepared=ctx._termination_prepared,
                        owner_identity=reader.owner_identity,read_file=reader.read_file,image_check=reader.image_check)
                except Exception:summary["diagnostic_codes"].append("REQUEST_ATTEMPT_CAPTURE_UNAVAILABLE")
                summary["native"]={"sealed":sealed,"session_sha256":sha256_hex(ctx._termination_prepared["session"].encode()),
                    "recorded_files_covered":bool(packet and packet["recorded_files_covered"]),"transport":reader.report(),
                    "capture_sha256":[r["capture"]["provenance"]["capture_sha256"] for r in packet["recordings"] if r["capture"]] if packet else []}
        projected=project_attempts(packet,summary["trials"],binding_hashes=binding_hashes);summary["native_projection"]=projected
        summary["diagnostic_codes"].extend(projected["diagnostic_codes"]);summary["http_transport"]=ctx.cprobe.report()
        if normal_only:
            scheduler_receipts = _normal_scheduler_receipts(packet, projected)
            scheduler_cases = set(scheduler_receipts)
            summary["normal_scheduler_cases"] = sorted(scheduler_cases)
            if scheduler_cases != {"req12-" + case for case in NORMAL_CASES}:
                summary["diagnostic_codes"].append(NORMAL_NATIVE_GAP)
            if summary["native"] and summary["native"]["transport"]["collection_gap"]:
                summary["diagnostic_codes"].append("REQUEST_ATTEMPT_CAPTURE_UNAVAILABLE")
        summary["diagnostic_codes"]=sorted(set(summary["diagnostic_codes"]))
        incomplete=bool(packet is None or not packet["recorded_files_covered"])
        gaps={"REQUEST_ATTEMPT_CLIENT_CLOSE_UNVERIFIED","REQUEST_ATTEMPT_NORMAL_CONTROL_UNVERIFIED","REQUEST_ATTEMPT_PROBE_UNAVAILABLE",
            "REQUEST_ATTEMPT_POLICY_WINDOW_UNVERIFIED","REQUEST_ATTEMPT_NATIVE_PREFLIGHT_UNAVAILABLE","REQUEST_ATTEMPT_SEAL_UNVERIFIED","REQUEST_ATTEMPT_CAPTURE_UNAVAILABLE",
            "REQUEST_ATTEMPT_OUTPUT_CAPTURE_INCOMPLETE","REQUEST_ATTEMPT_OUTPUT_LINK_UNAVAILABLE",
            "REQUEST_ATTEMPT_EVENT_BOUND_REACHED","REQUEST_ATTEMPT_INVOCATION_CAPTURE_INCOMPLETE","REQUEST_ATTEMPT_BODY_CALLBACK_UNAVAILABLE",
            "REQUEST_ATTEMPT_BINDING_KEY_UNAVAILABLE", NORMAL_NATIVE_GAP}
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
            "late_delivery_verified":False,"automatic_retry_verified":False,"request_attempt_scope_complete":False}
        normal={"attempted":bool(bycase.get("normal-first",{}).get("attempted")),
            "succeeded":all(bycase.get(c,{}).get("normal_shape_verified") for c in CASES[:2]) if bycase else None,
            "detail":"Two explicit noncancelled requests share an external ID; no late delivery or worker reclaim proof."}
        if normal_only:
            steps = [{"step": row["case_id"], "attempted": row["attempted"], "outcome": row["outcome"],
                      "succeeded": row["normal_shape_verified"] and row["policy_window_verified"],
                      "scheduler_observed": row["case_id"] in scheduler_cases} for row in summary["trials"]]
            if (packet and packet["recorded_files_covered"] is True
                    and not ctx._termination_gap and not ctx._termination_cleanup):
                for step in steps:
                    if step["succeeded"] and step["scheduler_observed"]:
                        step["scheduler_source_receipt"] = scheduler_receipts[step["step"]]
            attempted = any(step["attempted"] for step in steps)
            normal.update(attempted=attempted, succeeded=(len(steps) == len(NORMAL_CASES)
                          and all(step["succeeded"] for step in steps)) if attempted else None,
                          detail=summary["scope"])
            values.update(activation_steps=steps, activation_violations=[], activation_scope_complete=False,
                          activation_missing=sorted(set(summary["diagnostic_codes"]) | {
                              "REQUEST_ATTEMPT_TERMINATION_SCOPE_NOT_EXERCISED"}))
        return {k:{"value":v,"collected":True} for k,v in values.items()},normal,[],summary
