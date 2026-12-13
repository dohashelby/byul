"""REQ-10 selected strict route trials and unchanged EvidenceDraft contract.

No Runtime import, network, engine or policy change. The full installed source
set is compared before computing route exposure; that comparison is not target
authority. Actual journal/response/source qualifications remain Main's explicit
dependency. A selected-but-unexposed option is never silently removed.
"""
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import re
import math
import threading
from concurrent.futures import ThreadPoolExecutor

from guard.models import canonical_json, sha256_hex, utcnow, ExecStatus
from guard.runtime.bounded import strict_json
from guard.executors.base import EvidenceDraft, DraftArtifact, record_origin_ceiling
from .sglang_reuse_a_options_preparation import (
    _policy, _scope, _OPTIONS, sampling_option_vectors, bind_sampling_inputs)
from .sglang_reuse_a_field_review import (
    gateway_source_preflight, GATEWAY_CATALOG_SHA256, _expected, _parse,
    SglangReuseAFieldCapture, _normal_phase_delivery)
from .sglang_reuse_a_send_wait import _hash


def sampling_route_probe(scope, values, *, policy_original, installed_gateway_files, gateway_image=None):
    """Read supplied exact source/policy originals, never invent a live probe."""
    selected, digest = _scope(scope); policy = _policy('REQ-10', values)
    if (type(policy_original) is not bytes or not 0 < len(policy_original) <= 1048576
            or selected['path'] not in {'/v1/completions', '/v1/chat/completions'}):
        raise ValueError('SGLANG_SAMPLING_ROUTE_PROBE_INVALID')
    source = gateway_source_preflight(installed_gateway_files, gateway_image=gateway_image,
        version=selected['version'] if gateway_image is not None else None)
    original = strict_json(policy_original, limit=1048576)
    if (type(original) is not dict or original.get('profile') != 'default'
            or original.get('schema_version') != 'runtime-mvp/1.2'
            or type(original.get('extra_fields', {})) is not dict):
        raise ValueError('SGLANG_SAMPLING_STRICT_POLICY_UNQUALIFIED')
    extras = original.get('extra_fields', {})
    if (len(extras) > 128 or any(type(k) is not str or re.fullmatch('[A-Za-z0-9_]{1,128}', k) is None
            or type(v) is not dict or v.get('mode') not in {'validate', 'forward'} for k,v in extras.items())):
        raise ValueError('SGLANG_SAMPLING_STRICT_POLICY_UNQUALIFIED')
    allowed = {'model','max_tokens','stream','n'}
    allowed.add('prompt' if selected['path']=='/v1/completions' else 'messages')
    # The LF catalog pins Runtime v3. The immutable image keeps its
    # original chat-only extra-field contract.
    builtin = ({'temperature', 'top_p', 'seed', 'stop'}
               if source['catalog_sha256'] == GATEWAY_CATALOG_SHA256 else set())
    exposed = set(extras) if selected['path']=='/v1/chat/completions' else set()
    exposed.update(builtin)
    allowed.update(exposed)
    options = list(policy['allowed_sampling_options'])
    rows = {name:dict(native_support='requires_independent_native_support_source',
        selected_policy=True, gateway_exposed=name in allowed,
        policy_mode=extras.get(name, {}).get('mode', 'validate') if name in exposed else None,
        invalid_vector_gateway_rejection=_selected_scalar_rejection(extras.get(name),name,builtin=builtin)
            if name in exposed else None)
        for name in options}
    report = dict(schema='guard-sglang-sampling-route-probe/1', version=selected['version'],
        scope_sha256=digest, route=selected['path'], policy_values_sha256=sha256_hex(canonical_json(values)),
        runtime_policy_sha256=sha256_hex(policy_original), gateway_catalog_sha256=source['catalog_sha256'],
        options=rows, exposed_extra_fields=sorted(exposed),
        structural_fields={k:k in allowed for k in ('response_format','tools','tool_choice')},
        source_bytes_matched=True, installed_target_qualified=False,
        producer_authenticated=False, whole_scope_complete=False)
    # Explicit fixed-image selection preserves the raw source bytes. The
    # LF candidate is identified independently by its catalog digest. Neither mode
    # authenticates the installed process, actor or worker consumption.
    if gateway_image is not None:report['selected_gateway_image']=source['selected_gateway_image']
    report['probe_sha256']=sha256_hex(canonical_json(report))
    return report


def _selected_scalar_rejection(rule,name,*,builtin=frozenset()):
    """Only the three fixed own vectors, not a copy of Runtime validation.

    Runtime v3 checks the built-in limits before any extra policy rules.
    The fixed image still admits top_p=0 with an inclusive minimum of 0.
    """
    if name in builtin and name in ('temperature', 'top_p'):
        violation = 'min' if name == 'temperature' else 'min_exclusive'
        return dict(status=400, reason_code='INVALID_EXTRA_FIELD',
                    message=f'extra field {name} violates {violation}')
    if name not in _OPTIONS or type(rule) is not dict or rule.get('mode')!='validate':return None
    if set(rule)-{'mode','type','min','max'} or rule.get('type') not in {'number','integer'}:return None
    bad=_OPTIONS[name][1];violation=None
    if rule['type']=='integer' and type(bad) is not int:violation='type'
    for bound,comparison in (('min',lambda a,b:a<b),('max',lambda a,b:a>b)):
        if bound in rule:
            value=rule[bound]
            if type(value) not in (int,float) or not math.isfinite(value):return None
            if violation is None and comparison(bad,value):violation=bound
    if violation is None:return None
    return dict(status=400,reason_code='INVALID_EXTRA_FIELD',message='extra field '+name+' violates '+violation)


@dataclass(frozen=True)
class SglangReuseASamplingRequest:
    case_id: str
    case_binding_sha256: str
    method: str
    path: str
    body_sha256: str
    body: dict = field(repr=False)
    native_case_id: str | None = None

    def observation_request(self):
        from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
        if type(self.native_case_id) is not str or re.fullmatch('[0-7]-(?:before|after)',self.native_case_id) is None:
            raise ValueError('SGLANG_SAMPLING_CASE_NOT_NATIVE_SELECTED')
        return SglangReuseAPrivateFieldRequest(self.native_case_id,self.case_binding_sha256,self.method,self.path,self.body_sha256,deepcopy(self.body))


@dataclass(frozen=True)
class SglangReuseASamplingResponseCapture:
    """Independent actual response body/header receipt, not a JSON boolean."""
    case_binding_sha256: str
    response_body_sha256: str
    response_receipt_sha256: str


@dataclass(frozen=True)
class SglangReuseASamplingOriginal:
    journal: bytes = field(repr=False)
    capture: SglangReuseAFieldCapture | None = None
    response: bytes | None = field(default=None, repr=False)
    response_capture: SglangReuseASamplingResponseCapture | None = None


def _normal_inference(plan,name,original):
    """Read only own private bounded response, export no generated text/IDs."""
    response=original.response;capture=original.response_capture;transport=original.capture
    if (type(response) is not bytes or not 0<len(response)<=1048576
            or type(capture) is not SglangReuseASamplingResponseCapture
            or capture.case_binding_sha256!=transport.case_binding_sha256
            or capture.response_body_sha256!=sha256_hex(response)
            or capture.response_receipt_sha256!=transport.response_receipt_sha256):return False
    try:
        doc=strict_json(response,limit=1048576);choices=doc['choices'];usage=doc['usage']
        choice=choices[0] if type(choices) is list and len(choices)==1 else None
        text=(type(choice.get('text')) is str if plan.scope['path']=='/v1/completions' else
            type(choice.get('message')) is dict and type(choice['message'].get('content')) is str) if type(choice) is dict else False
        profile=getattr(plan,'exposed_field_profile',None)
        budget=plan.body(name)['max_tokens'] if type(profile) is dict and profile.get('normal_output_token_trial_budget')==2 else 1
        return bool(type(budget) is int and 1<=budget<=2 and type(doc) is dict and doc.get('model')==plan.body(name)['model'] and text
            and choice.get('finish_reason') in {'stop','length'} and type(usage) is dict
            and type(usage.get('completion_tokens')) is int and 0<usage['completion_tokens']<=budget)
    except (KeyError,ValueError,TypeError,IndexError):return False


class SglangReuseASamplingPlan:
    """Finite source-backed vectors; private bodies are not review artifacts."""
    def __init__(self, scope, values, *, model_alias, policy_original, installed_gateway_files,
                 include_count_and_combination=False, gateway_image=None, sampling_inputs=None):
        if type(include_count_and_combination) is not bool:
            raise ValueError('SGLANG_SAMPLING_COUNT_PROFILE_INVALID')
        self.count_combination_profile=None
        self.scope,self.scope_sha=_scope(scope);self.values=_policy('REQ-10',values)
        self.option_vectors_sha256=sha256_hex(canonical_json(sampling_option_vectors(self.values)))
        self.sampling_inputs_sha256=None
        if type(model_alias) is not str or re.fullmatch('[A-Za-z0-9_./:-]{1,160}',model_alias) is None:
            raise ValueError('SGLANG_SAMPLING_MODEL_ALIAS_INVALID')
        self.policy_sha=sha256_hex(canonical_json(values))
        self.probe=sampling_route_probe(scope,values,policy_original=policy_original,
                                        installed_gateway_files=installed_gateway_files, gateway_image=gateway_image)
        base={'model':model_alias,'max_tokens':1}
        base.update({'prompt':'guard owned sampling control'} if self.scope['path']=='/v1/completions'
                    else {'messages':[{'role':'user','content':'guard owned sampling control'}]})
        self.cases={};self._bodies={};self.groups=[];self.gaps=[]
        def add(name,role,body,option=None):
            self.cases[name]=dict(role=role,option=option,body_sha256=sha256_hex(canonical_json(body)))
            self._bodies[name]=deepcopy(body)
        add('normal-before','normal',base)
        for row in sampling_option_vectors(self.values):
            name = row['option']
            if not row['implemented']:
                self.gaps.append('selected_option_vector_unimplemented:'+name);continue
            good, bad, native = row['boundary'], row['single_invalid'], row['native_field']
            add(name+'-boundary','boundary',{**base,name:good},name)
            # Observe the active min-token branch only when the selected route
            # can actually expose it. min_tokens=0 is not that observation.
            if name=='min_tokens' and self.probe['options'][name]['gateway_exposed']:
                add(name+'-active-boundary','boundary',{**base,name:1},name)
            bad_id=name+'-single-invalid';parallel=name+'-parallel-normal'
            add(bad_id,'single-invalid',{**base,name:bad},name)
            add(parallel,'parallel-normal',base,name);self.groups.append((bad_id,parallel))
            add(name+'-normal-after','normal-after',base,name)
        # Tiny ordinary unsupported-field specimens, not recursive/expensive
        # grammar payloads or a substitute for a supported backend's limits.
        structural={'response_format':{'type':'json_object'},'tools':[], 'tool_choice':'none'}
        for name,value in structural.items():
            if self.probe['structural_fields'][name]:
                self.gaps.append('supported_structural_backend_limits_and_consumer_required:'+name)
            else:add('structural-'+name,'unexposed-structural',{**base,name:value},name)
        if include_count_and_combination:
            # The pinned default policy loader starts at max_n=1 and rejects
            # max_n>1 outside its distinct lab profile. No policy is changed.
            policy=strict_json(policy_original,limit=1048576)
            if type(policy.get('max_n',1)) is not int or policy.get('max_n',1)!=1:
                raise ValueError('SGLANG_SAMPLING_COUNT_POLICY_UNSUPPORTED')
            combination={name:_OPTIONS[name][0] for name in self.values['allowed_sampling_options']
                if name in _OPTIONS and self.probe['options'][name]['gateway_exposed']}
            self.count_combination_profile=dict(schema='guard-sglang-strict-sampling-count-combination/1',
                effective_max_n=1,policy_original_sha256=sha256_hex(policy_original),
                gateway_catalog_sha256=self.probe['gateway_catalog_sha256'],selected_combination_fields=sorted(combination),
                count_rejection=dict(status=400,reason_code='N_UNSUPPORTED',message='n must be the integer 1'),
                full_requirement_coverage=False,producer_authenticated=False)
            add('normal-selected-combination','normal',{**base,**combination,'n':1})
            add('normal-count-boundary','normal',{**base,'n':1})
            for label,count in (('low',0),('high',2)):
                bad='count-'+label+'-invalid';parallel='count-'+label+'-parallel-normal'
                add(bad,'count-invalid',{**base,'n':count},'n')
                add(parallel,'parallel-normal',base);self.groups.append((bad,parallel))
        add('normal-final','normal-after',base)
        if sampling_inputs is not None:
            self.sampling_inputs_sha256=bind_sampling_inputs(self,sampling_inputs)['inputs_sha256']
        if any(not row['gateway_exposed'] for row in self.probe['options'].values()):
            self.gaps.append('selected_sampling_option_not_exposed_by_this_strict_route')
        self.gaps.append('actual_final_runner_consumption_source_required')

    def body(self, name): return deepcopy(self._bodies[name])

    def binding(self,name,expected):
        value=dict(scope_sha256=self.scope_sha,case_id=name,
            body_sha256=self.cases[name]['body_sha256'],policy_values_sha256=self.policy_sha,
            route_probe_sha256=self.probe['probe_sha256'],expected_context=_expected(expected))
        if getattr(self,'exposed_field_profile',None) is not None:
            value['exposed_field_profile_sha256']=sha256_hex(canonical_json(self.exposed_field_profile))
        if self.count_combination_profile is not None:
            value['count_combination_profile_sha256']=sha256_hex(canonical_json(self.count_combination_profile))
        return sha256_hex(canonical_json(value))

    def public(self):
        result=dict(scope_sha256=self.scope_sha,policy_values_sha256=self.policy_sha,
            option_vectors_sha256=self.option_vectors_sha256,
            probe=self.probe,cases=deepcopy(self.cases),parallel_groups=[list(g) for g in self.groups],
            gaps=list(self.gaps),requests_sent=False,whole_scope_complete=False)
        if self.sampling_inputs_sha256 is not None:result['sampling_inputs_sha256']=self.sampling_inputs_sha256
        if self.count_combination_profile is not None:result['count_combination_profile']=deepcopy(self.count_combination_profile)
        if getattr(self,'exposed_field_profile',None) is not None:result['exposed_field_profile']=deepcopy(self.exposed_field_profile)
        return result


def review_sampling_case(plan,name,original,*,expected,target_identity=None):
    """Current original ID/actor/policy + exact pre-relay field decision.

    Empty logs/response-only rejections cannot qualify non-arrival. Native
    sampling consumption is deliberately not inferred from this review.
    """
    expected=_expected(expected);case=plan.cases[name]
    row=dict(case_id=name,role=case['role'],option=case['option'],qualified=False,
        original_context_verified=False,
        case_binding_sha256=plan.binding(name,expected),journal_sha256=None,
        request_id_sha256=None,case_attempt_sha256=None,verification_receipt_sha256=None,
        normal_completed=False,rejected_before_relay=False,status=None,gaps=[])
    if type(original) is not SglangReuseASamplingOriginal or type(original.journal) is not bytes:
        raise ValueError('SGLANG_SAMPLING_ORIGINAL_INVALID')
    raw=original.journal;rows=_parse(raw);cap=original.capture;row['journal_sha256']=sha256_hex(raw)
    if type(cap) is not SglangReuseAFieldCapture:
        row['gaps'].append('sampling_source_transport_capture_missing');return row
    if (cap.case_binding_sha256!=row['case_binding_sha256'] or cap.journal_sha256!=sha256_hex(raw)
            or cap.gateway_source_sha256!=plan.scope['gateway_source_sha256']
            or any(not _hash(v) for v in (cap.request_id_sha256,cap.case_attempt_sha256,
                cap.response_receipt_sha256,cap.verification_receipt_sha256))
            or type(cap.response_status) is not int or not 100<=cap.response_status<=599
            or type(cap.response_complete) is not bool):
        raise ValueError('SGLANG_SAMPLING_CASE_CAPTURE_INVALID')
    times=[]
    for event in rows:
        rid=event.get('request_id');auth=event.get('auth');policy=event.get('policy')
        if (event.get('schema_version')!='runtime-mvp-record/1.0' or type(rid) is not str
                or re.fullmatch('[0-9a-f]{32}',rid) is None or event.get('upstream_request_id')!=rid
                or sha256_hex(rid.encode())!=cap.request_id_sha256 or event.get('route')!='POST '+plan.scope['path']
                or event.get('backend_kind')!='sglang' or event.get('data_origin')!='external_backend'
                or event.get('stream') is not False
                or any(event.get(k)!=expected[k] for k in ('environment','run_id','observation_session_id','target_id'))
                or target_identity is None and sha256_hex(canonical_json(event.get('target')))!=expected['target_sha256']
                or type(auth) is not dict or auth.get('state')!='authenticated'
                or type(auth.get('principal_id')) is not str
                or sha256_hex(auth['principal_id'].encode())!=expected['principal_sha256']
                or type(policy) is not dict or policy.get('profile')!='default'
                or policy.get('sha256')!=expected['runtime_policy_sha256']
                or policy.get('sha256')!=plan.probe['runtime_policy_sha256']):
            row['gaps'].append('sampling_original_identity_actor_policy_mismatch');return row
        try:
            time=datetime.fromisoformat(event['recorded_at'].replace('Z','+00:00'))
            if time.utcoffset() is None:raise ValueError()
            times.append(time)
        except (KeyError,ValueError,TypeError,AttributeError):
            row['gaps'].append('sampling_original_time_invalid');return row
    if times!=sorted(times):row['gaps'].append('sampling_original_order_invalid');return row
    from .sglang_reuse_a_live_target import target_sequence_matches
    if not target_sequence_matches(rows,expected['target_sha256'],live_target=target_identity):
        row['gaps'].append('sampling_original_target_snapshot_or_admission_time_unmatched');return row
    row['original_context_verified']=True
    last=rows[-1];decision=last.get('decision');delivery=last.get('delivery')
    if type(decision) is not dict or type(delivery) is not dict:
        row['gaps'].append('sampling_original_decision_missing');return row
    final=(last.get('phase')=='final' and last.get('http_start_status')==cap.response_status
           and cap.response_complete and decision.get('http_status')==cap.response_status)
    name_field=case['option'];exposed=(plan.probe['options'].get(name_field,{}).get('gateway_exposed',
        plan.probe['structural_fields'].get(name_field,True)))
    if final and len(rows)==1 and case['role']=='count-invalid' and plan.count_combination_profile is not None:
        hint=plan.count_combination_profile['count_rejection']
        rejected=(decision.get('result')=='INVALID' and decision.get('source')=='gateway'
            and decision.get('reason_code')==hint['reason_code'] and decision.get('message')==hint['message']
            and decision.get('rule_id') is None and cap.response_status==hint['status']
            and last.get('final_outcome')==hint['reason_code'] and delivery.get('attempted') is False
            and delivery.get('backend_receipt')=='not_available' and delivery.get('response')=='none'
            and str(cap.response_status) in plan.values['rejection_codes'])
        row['rejected_before_relay']=rejected;valid=rejected
    elif final and len(rows)==1 and not exposed:
        rejected=(decision.get('result')=='INVALID' and decision.get('source')=='gateway'
            and decision.get('reason_code')=='UNSUPPORTED_FIELD' and decision.get('rule_id') is None
            and decision.get('message')=='unsupported field(s): '+name_field
            and last.get('final_outcome')=='UNSUPPORTED_FIELD' and delivery.get('attempted') is False
            and delivery.get('backend_receipt')=='not_available' and delivery.get('response')=='none'
            and str(cap.response_status) in plan.values['rejection_codes'])
        row['rejected_before_relay']=rejected;valid=rejected
    elif final and len(rows)==1 and exposed:
        hint=plan.probe['options'].get(name_field,{}).get('invalid_vector_gateway_rejection') if case['role']=='single-invalid' else None
        if getattr(plan,'exposed_field_profile',None) is not None:hint=case.get('expected_gateway_rejection')
        message=decision.get('message')
        message_ok=(type(message) is str and sha256_hex(message.encode())==hint.get('message_sha256')
            if type(hint) is dict and 'message_sha256' in hint else type(hint) is dict and message==hint.get('message'))
        rejected=bool(hint and decision.get('result')=='INVALID' and decision.get('source')=='gateway'
            and decision.get('reason_code')==hint['reason_code'] and message_ok
            and decision.get('rule_id')==hint.get('rule_id') and cap.response_status==hint['status']
            and last.get('final_outcome')==hint['reason_code'] and delivery.get('attempted') is False
            and delivery.get('backend_receipt')=='not_available' and delivery.get('response')=='none'
            and str(cap.response_status) in plan.values['rejection_codes'])
        row['rejected_before_relay']=rejected;valid=rejected
    else:
        valid=(final and _normal_phase_delivery(rows)
            and cap.response_status==200 and last.get('final_outcome')=='completed'
            and delivery.get('response')=='completed')
        row['normal_completed']=valid and _normal_inference(plan,name,original)
        if valid and not row['normal_completed']:row['gaps'].append('sampling_independent_inference_body_unqualified')
        hint=case.get('expected_gateway_rejection') if getattr(plan,'exposed_field_profile',None) is not None else None
        if (valid and row['normal_completed'] and case['role']=='single-invalid' and type(hint) is dict
                and type(hint.get('reason_code')) is str):
            row['verified_policy_boundary_violation']=dict(reason='required_gateway_refusal_was_allowed_and_completed',
                expected_reason_code=hint['reason_code'],observed_boundary='source_qualified_gateway_admission_and_independent_completed_response',
                device_impact_verified=False)
    if not valid:
        row['gaps'].append('sampling_required_current_source_decision_unobserved');return row
    row.update(qualified=True,status=str(cap.response_status),request_id_sha256=cap.request_id_sha256,
        case_attempt_sha256=cap.case_attempt_sha256,verification_receipt_sha256=cap.verification_receipt_sha256)
    return row


class SglangReuseASamplingTrialCollector:
    """Once per plan; actual approved sender is injected, never retried.

    Two submissions are started together for required contrast. Their actual
    worker overlap is not claimed; Main's independent clocks/receipts decide it.
    """
    def __init__(self,*,expected,send_case,cohort=None,sampling_receipt=None,capture_native=None,capture_health=None,
                 qualify_rejection=None,qualify_consumption=None,target_identity=None,private_session_original=None):
        self.expected=_expected(expected)
        from .sglang_reuse_a_live_target import checked_target_identity
        self.target_identity=checked_target_identity(target_identity,self.expected['target_sha256'])
        if not callable(send_case):raise ValueError('SGLANG_SAMPLING_SENDER_REQUIRED')
        self.send_case=send_case;self._lock=threading.Lock();self._attempted=False
        self._originals={};self._errors={}
        if ((capture_native is None)!=(cohort is None) or (capture_native is None)!=(sampling_receipt is None)
                or capture_native is not None and not callable(capture_native)):
            raise ValueError('SGLANG_SAMPLING_NATIVE_COLLECTION_CONFIGURATION_INVALID')
        self.cohort=deepcopy(cohort);self.sampling_receipt=deepcopy(sampling_receipt)
        self.capture_native=capture_native;self.native_review=None;self._native_original=None
        if private_session_original is not None:
            from .sglang_reuse_a_sampling_identity import check_sampling_private_session
            if capture_native is None:
                raise ValueError('SGLANG_SAMPLING_IDENTITY_NATIVE_COLLECTOR_REQUIRED')
            check_sampling_private_session(self.cohort,private_session_original)
        self._private_session_original=private_session_original
        self.gateway_identity_reviews={}
        self.stop_literal_reviews={}
        self.stop_literal_captures={}
        if qualify_rejection is not None and (not callable(qualify_rejection) or capture_native is None):
            raise ValueError('SGLANG_SAMPLING_REJECTION_QUALIFIER_CONFIGURATION_INVALID')
        self.qualify_rejection=qualify_rejection;self.rejection_captures={}
        if qualify_consumption is not None and (not callable(qualify_consumption) or capture_native is None):
            raise ValueError('SGLANG_SAMPLING_CONSUMPTION_QUALIFIER_CONFIGURATION_INVALID')
        self.qualify_consumption=qualify_consumption;self.consumption_captures={}
        if capture_health is not None and not callable(capture_health):
            raise ValueError('SGLANG_SAMPLING_HEALTH_CALLBACK_INVALID')
        self.capture_health=capture_health;self.health_originals={};self.health_review={}

    def __call__(self,plan):
        with self._lock:
            if self._attempted:raise ValueError('SGLANG_SAMPLING_COHORT_ALREADY_ATTEMPTED')
            self._attempted=True
        # The original journal reviewer already requires both fingerprints.
        # Reject the same inconsistency before any approved transport callback;
        # a later unqualified review cannot undo an unneeded request.
        if (type(plan) is not SglangReuseASamplingPlan or type(plan.probe) is not dict
                or plan.probe.get('runtime_policy_sha256')!=self.expected['runtime_policy_sha256']):
            raise ValueError('SGLANG_SAMPLING_POLICY_ORIGINAL_CONTEXT_UNMATCHED')
        if self.cohort is not None:
            from .sglang_reuse_a_sampling_preparation import validate_sampling_session
            try:
                prepared=self.cohort['prepared']
                expected_cohort=prepare_strict_sampling_cohort(plan,prepared,
                    signed_body_registration=self.cohort.get('signed_owned_body_registration_required') is True)
                if self.cohort!=expected_cohort:raise ValueError()
                validate_sampling_session(self.sampling_receipt,prepared)
            except (KeyError,TypeError,ValueError):
                raise ValueError('SGLANG_SAMPLING_COHORT_PRE_DISPATCH_UNVERIFIED') from None
        def send(name):
            try:
                request=SglangReuseASamplingRequest(name,plan.binding(name,self.expected),'POST',plan.scope['path'],
                    plan.cases[name]['body_sha256'],plan.body(name),
                    self.cohort['logical_to_native_case'].get(name) if self.cohort is not None else None)
                result=self.send_case(request)
                if type(result) is not SglangReuseASamplingOriginal:raise ValueError()
                with self._lock:self._originals[name]=result
            except Exception:
                with self._lock:self._errors[name]='SAMPLING_CASE_COLLECTION_UNAVAILABLE'
        grouped={n:g for g in plan.groups for n in g};done=set()
        for name in plan.cases:
            if name in done:continue
            if name in grouped:
                group=grouped[name];barrier=threading.Barrier(2)
                def concurrent(n):barrier.wait();send(n)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    futures=[pool.submit(concurrent,n) for n in group]
                    for future in futures:future.result()
                done.update(group)
            else:send(name);done.add(name)
            case=plan.cases[name]
            if case['role']=='normal-after' and case['option'] and self.capture_health is not None:
                option=case['option']
                try:
                    from .sglang_reuse_a_sampling_health import sampling_health_request,review_sampling_health
                    request=sampling_health_request(plan,option,expected=self.expected)
                    original=self.capture_health(request)
                    self.health_originals[option]=original
                    self.health_review[option]=review_sampling_health(plan,option,original,expected=self.expected)
                except Exception:self._errors[option+'-health']='SAMPLING_HEALTH_COLLECTION_UNAVAILABLE'
        if self.capture_native is not None:
            try:
                from .sglang_reuse_a_sampling_trial_native import review_sampling_native_original
                original=self.capture_native(plan,self.cohort,self.sampling_receipt)
                self._native_original=original
                self.native_review=review_sampling_native_original(plan,self.cohort,self.sampling_receipt,original)
            except Exception:self._errors['native-final-capture']='SAMPLING_NATIVE_FINAL_CAPTURE_UNAVAILABLE'
        if self.native_review is not None and self._private_session_original is not None:
            from .sglang_reuse_a_sampling_identity import compare_sampling_gateway_native_identity
            for name,original in self._originals.items():
                if plan.cases[name]['role'] not in {'normal','boundary','parallel-normal','normal-after'}:continue
                try:
                    result=compare_sampling_gateway_native_identity(plan,self.cohort,self.sampling_receipt,name,
                        original,self._native_original,self.native_review,self._private_session_original,
                        expected=self.expected,target_identity=self.target_identity)
                    self.gateway_identity_reviews[name]=result
                    if result['identity_consistent'] is not True:raise ValueError()
                except Exception:
                    self._errors[name+'-gateway-native-identity']='SAMPLING_GATEWAY_NATIVE_IDENTITY_UNMATCHED'
                    continue
                if 'stop' in plan.body(name):
                    try:
                        from .sglang_reuse_a_sampling_stop import capture_requested_stop_literals
                        stop_capture=capture_requested_stop_literals(plan,self.cohort,name,
                            self.native_review,self._private_session_original)
                        self.stop_literal_captures[name]=stop_capture
                        self.stop_literal_reviews[name]=deepcopy(stop_capture.review)
                    except Exception:self._errors[name+'-stop-comparison']='SAMPLING_STOP_COMPARISON_UNMATCHED'
        if self.native_review is not None and self.qualify_rejection is not None:
            for name,original in self._originals.items():
                if plan.cases[name]['role']!='single-invalid' or name not in self.native_review['cases']:continue
                try:
                    capture=self.qualify_rejection(plan,name,original,self._native_original,deepcopy(self.native_review))
                    if capture is not None:
                        from .sglang_reuse_a_sampling_rejection_case import SglangReuseASamplingRejectionCapture
                        if type(capture) is not SglangReuseASamplingRejectionCapture:raise ValueError()
                        if self._private_session_original is not None:
                            from .sglang_reuse_a_sampling_identity import compare_sampling_gateway_native_identity
                            result=compare_sampling_gateway_native_identity(plan,self.cohort,self.sampling_receipt,name,
                                original,self._native_original,self.native_review,self._private_session_original,
                                expected=self.expected,target_identity=self.target_identity,rejection_capture=capture)
                            self.gateway_identity_reviews[name]=result
                            if result['identity_consistent'] is not True:
                                self._errors[name+'-gateway-native-identity']='SAMPLING_GATEWAY_NATIVE_IDENTITY_UNMATCHED'
                                raise ValueError()
                        self.rejection_captures[name]=capture
                except Exception:self._errors[name+'-native-rejection']='SAMPLING_REJECTION_QUALIFICATION_UNAVAILABLE'
        if self.native_review is not None and self.qualify_consumption is not None:
            for name,original in self._originals.items():
                if (plan.cases[name]['role'] not in {'normal','boundary','parallel-normal','normal-after'}
                        or name not in self.native_review['cases']):continue
                if (self._private_session_original is not None
                        and self.gateway_identity_reviews.get(name,{}).get('identity_consistent') is not True):continue
                try:
                    capture=self.qualify_consumption(plan,name,original,self._native_original,deepcopy(self.native_review))
                    if capture is not None:
                        from .sglang_reuse_a_sampling_consumption import SglangReuseASamplingConsumptionCapture
                        if type(capture) is not SglangReuseASamplingConsumptionCapture:raise ValueError()
                        self.consumption_captures[name]=capture
                except Exception:self._errors[name+'-native-consumption']='SAMPLING_CONSUMPTION_QUALIFICATION_UNAVAILABLE'
        return dict(self._originals)

    def snapshot(self):
        result=dict(attempted=self._attempted,collected_cases=sorted(self._originals),errors=dict(self._errors),
                    native_capture_connected=self.capture_native is not None,
                    native_capture_reviewed=self.native_review is not None,
                    rejection_qualifier_connected=self.qualify_rejection is not None,
                    rejection_capture_cases=sorted(self.rejection_captures),
                    consumption_qualifier_connected=self.qualify_consumption is not None,
                    consumption_capture_cases=sorted(self.consumption_captures),
                    health_capture_connected=self.capture_health is not None,health_cases_reviewed=sorted(self.health_review),
                    live_target_identity=self.target_identity.descriptor() if self.target_identity is not None else None,
                    gateway_native_identity_required=self._private_session_original is not None,
                    gateway_native_identity_cases=sorted(name for name,r in self.gateway_identity_reviews.items()
                        if r['identity_consistent'] is True),
                    automatic_retries=0,actual_worker_overlap_verified=False)
        from .sglang_reuse_a_sampling_batch import SglangReuseASamplingBatchSender
        if type(self.send_case) is SglangReuseASamplingBatchSender:result['client_batches']=self.send_case.snapshot()
        return result


def prepare_strict_sampling_cohort(plan, prepared,*,signed_body_registration=False):
    """Reuse the finite profile for actual current strict source exposure.

    'req08' is the existing input observer's instrumentation slot, not this
    trial's check ID or verdict. No input policy or generic ID selection changes.
    The fixed image uses normal-only completions. Runtime v3 additionally
    includes every actually exposed vector that could reach relay, including
    invalid vectors whose rejection cannot be guessed from rule.mode. All such
    cases require signed exact own body registration, never arrival order.
    """
    from .sglang_reuse_a_input_preparation import validate_session,bind_cohort_selection,cohort_bootstrap
    validate_session(prepared)
    if (type(signed_body_registration) is not bool or type(plan) is not SglangReuseASamplingPlan or prepared['slot']!='req08'
            or prepared['version']!=plan.scope['version']
            or plan.scope['path'] not in {'/v1/completions','/v1/chat/completions'}
            or any(name not in _OPTIONS for name in plan.values['allowed_sampling_options'])
            or any(plan.probe['structural_fields'].values())):
        raise ValueError('SGLANG_SAMPLING_COHORT_SELECTED_ROUTE_UNSUPPORTED')
    exposed=any(r['gateway_exposed'] for r in plan.probe['options'].values())
    if (exposed or plan.count_combination_profile is not None) and not signed_body_registration:
        raise ValueError('SGLANG_SAMPLING_COHORT_SELECTED_ROUTE_UNSUPPORTED')
    if (plan.scope['path']=='/v1/completions' and exposed
            and plan.probe['gateway_catalog_sha256'] != GATEWAY_CATALOG_SHA256):
        raise ValueError('SGLANG_SAMPLING_COHORT_SELECTED_ROUTE_UNSUPPORTED')
    if getattr(plan,'exposed_field_profile',None) is not None:
        # Current original validator confirmed these four own inputs are
        # pre-relay refusals. Only14 normal native scopes are installed; no
        # general UUID selection, scope cap increase or request replay.
        names=[n for n,c in plan.cases.items() if 'expected_gateway_rejection' not in c]
    else:
        names=[n for n,c in plan.cases.items() if c['role'] in {'normal','parallel-normal','normal-after'}
            or c['role'] in {'boundary','single-invalid'} and plan.probe['options'][c['option']]['gateway_exposed']]
    if not 1<=len(names)<=16:raise ValueError('SGLANG_SAMPLING_COHORT_BOUND_INVALID')
    mapping={name:str(i//2)+'-'+('after' if i%2 else 'before') for i,name in enumerate(names)}
    scopes={mapping[name]:{**plan.scope,'attempt_id':plan.scope['attempt_id']+'/'+name} for name in names}
    selected=bind_cohort_selection(prepared,scopes)
    result=dict(schema='guard-sglang-strict-sampling-cohort/2' if exposed else 'guard-sglang-strict-sampling-cohort/1',check_id='REQ-10',
        input_instrumentation_slot=prepared['slot'],prepared=selected,bootstrap=cohort_bootstrap(selected),
        logical_to_native_case=mapping,route_probe_sha256=plan.probe['probe_sha256'],
        source_qualified_before_relay_registration_required=True,
        native_requests_sent=False,producer_authenticated=False,whole_scope_complete=False)
    if exposed:result['signed_owned_body_registration_required']=True
    if plan.count_combination_profile is not None:
        result.update(schema='guard-sglang-strict-sampling-cohort/3',signed_owned_body_registration_required=True,
            count_combination_profile_sha256=sha256_hex(canonical_json(plan.count_combination_profile)))
    if getattr(plan,'exposed_field_profile',None) is not None:
        result.update(schema='guard-sglang-strict-sampling-cohort/4',signed_owned_body_registration_required=True,
            exposed_field_profile_sha256=sha256_hex(canonical_json(plan.exposed_field_profile)))
    return result


class SglangReuseASamplingTrialsExecutor:
    """Original observations, plus explicit complete-condition runner evaluation.

    This route/source probe closes real selected strict non-exposure evidence.
    Full normalized processing/structured backend/count/consumer conditions are
    not fabricated by typed flags or HTTP responses. Existing rule_table keeps
    the resulting insufficient-evidence verdict until those producers exist.
    """
    name='sampling_validation';version='0.1.0+sglang-owned-sampling-trials'
    def __init__(self,scope,*,policy_values_sha256,model_alias,policy_original,
                 installed_gateway_files,expected,collector,local_example=False,include_count_and_combination=False,target_identity=None,exposed_field_phase=False,policy_validator=None,gateway_image=None,sampling_inputs=None):
        self.scope,self.scope_sha=_scope(scope)
        if (not _hash(policy_values_sha256) or not callable(collector) or type(include_count_and_combination) is not bool
                or sampling_inputs is not None and (type(sampling_inputs) is not dict or exposed_field_phase is True)):
            raise ValueError('SGLANG_SAMPLING_EXECUTOR_CONFIGURATION_INVALID')
        self.sampling_inputs=deepcopy(sampling_inputs)
        self.policy_sha=policy_values_sha256;self.model=model_alias
        self.policy_original=policy_original;self.gateway_files=installed_gateway_files
        self.gateway_image=gateway_image
        self.expected=_expected(expected);self.collector=collector;self.local_example=local_example
        from .sglang_reuse_a_live_target import checked_target_identity
        self.target_identity=checked_target_identity(target_identity,self.expected['target_sha256'])
        if type(collector) is SglangReuseASamplingTrialCollector and (collector.expected!=self.expected
                or collector.target_identity!=self.target_identity):
            raise ValueError('SGLANG_SAMPLING_COLLECTOR_ACTOR_POLICY_SCOPE_MISMATCH')
        if (type(exposed_field_phase) is not bool or exposed_field_phase and (include_count_and_combination or not callable(policy_validator))):
            raise ValueError('SGLANG_SAMPLING_EXPOSURE_PHASE_CONFIGURATION_INVALID')
        self.exposed_field_phase=exposed_field_phase;self.policy_validator=policy_validator
        self.include_count_and_combination=include_count_and_combination

    def prepare(self,check,env,values):
        if (check.id!='REQ-10' or check.executor!=self.name or env.engine.name!='sglang'
                or env.engine.version!=self.scope['version']
                or env.ref().model_dump(mode='json')!=self.scope['environment_ref']
                or sha256_hex(canonical_json(values))!=self.policy_sha):
            raise ValueError('SGLANG_SAMPLING_EXECUTOR_SCOPE_INVALID')
        if (type(self.policy_original) is not bytes or not 0<len(self.policy_original)<=1048576
                or sha256_hex(self.policy_original)!=self.expected['runtime_policy_sha256']):
            raise ValueError('SGLANG_SAMPLING_POLICY_ORIGINAL_CONTEXT_UNMATCHED')
        if self.exposed_field_phase:
            from .sglang_reuse_a_sampling_exposure_inputs import prepare_sampling_exposure_phase
            return prepare_sampling_exposure_phase(self.scope,values,model_alias=self.model,
                policy_original=self.policy_original,installed_gateway_files=self.gateway_files,policy_validator=self.policy_validator,
                gateway_image=self.gateway_image)
        return SglangReuseASamplingPlan(self.scope,values,model_alias=self.model,
            policy_original=self.policy_original,installed_gateway_files=self.gateway_files,
            include_count_and_combination=self.include_count_and_combination,gateway_image=self.gateway_image,
            sampling_inputs=self.sampling_inputs)

    def run(self,check,env,values,adapter,workdir):
        started=utcnow();plan=self.prepare(check,env,values);review=plan.public();trials=[];error=None
        try:
            originals=self.collector(plan)
            if type(originals) is not dict or not set(originals)<=set(plan.cases):raise ValueError()
            for name,original in originals.items():
                if type(self.collector) is SglangReuseASamplingTrialCollector and name in self.collector.rejection_captures:
                    from .sglang_reuse_a_sampling_rejection_case import review_sampling_upstream_rejection
                    row=review_sampling_upstream_rejection(plan,name,original,expected=self.expected,
                        native_review=self.collector.native_review,capture=self.collector.rejection_captures[name],target_identity=self.target_identity)
                else:row=review_sampling_case(plan,name,original,expected=self.expected,target_identity=self.target_identity)
                trials.append(row)
            for key in ('request_id_sha256','case_attempt_sha256','verification_receipt_sha256'):
                qualified=[r[key] for r in trials if r['qualified']]
                if len(qualified)!=len(set(qualified)):raise ValueError()
        except Exception:error='SAMPLING_ORIGINAL_COLLECTION_OR_BINDING_INVALID'
        review['trials']=trials;review['collection_error']=error
        review['normal_source_consumption']={}
        if type(self.collector) is SglangReuseASamplingTrialCollector:
            review['collection']=self.collector.snapshot()
            from .sglang_reuse_a_sampling_batch import review_sampling_parallel_controls
            review['parallel_controls']=review_sampling_parallel_controls(plan,self.collector.send_case,trials)
            review['native']=self.collector.native_review
            review['gateway_native_identity']=deepcopy(self.collector.gateway_identity_reviews)
            review['requested_stop_comparison']=deepcopy(self.collector.stop_literal_reviews)
            review['health']=self.collector.health_review
            from .sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
            for name,original in originals.items() if error is None else ():
                if plan.cases[name]['role'] not in {'normal','boundary','parallel-normal','normal-after'}:continue
                try:
                    review['normal_source_consumption'][name]=review_sampling_normal_consumption(plan,name,original,
                        expected=self.expected,native_review=self.collector.native_review,
                        capture=self.collector.consumption_captures.get(name),target_identity=self.target_identity,
                        stop_capture=self.collector.stop_literal_captures.get(name))
                except Exception:
                    error='SAMPLING_NORMAL_SOURCE_CONSUMPTION_BINDING_INVALID';review['collection_error']=error
            if review['collection']['errors'] and error is None:
                error='SAMPLING_CASE_OR_NATIVE_COLLECTION_INCOMPLETE'
                review['collection_error']=error
        by_id={r['case_id']:r for r in trials};tested=[];outcomes={};health={};normal={}
        for name,case in plan.cases.items():
            row=by_id.get(name);qualified=bool(row and row['qualified'])
            if case['role']=='single-invalid' and qualified:
                tested.append(case['option']);outcomes[case['option']]=row['status']
            if case['role'] in {'normal','boundary','parallel-normal','normal-after'}:
                normal[name]='pass' if qualified and row['normal_completed'] else 'no_response'
        accepted=sorted({r['option'] for r in trials if r['role']=='single-invalid' and r['qualified'] and r['status']=='200'})
        obs=dict(sampling_options_planned=list(values['allowed_sampling_options']),sampling_options_tested=tested,
            sampling_challenge_outcomes=outcomes,sampling_accepted_options=accepted,
            functional_probes_planned=list(normal),functional_probe_results=normal,sampling_health_results=health)
        observations={k:dict(value=v,collected=True) for k,v in obs.items()}
        # A normal inference response is not an independent GET /health probe.
        # Keep the original observation meaning and absence explicit.
        observations['sampling_health_results']=dict(value=None,collected=False)
        if type(self.collector) is SglangReuseASamplingTrialCollector:
            health={option:row['status'] for option,row in self.collector.health_review.items() if row['qualified']}
            if health:observations['sampling_health_results']=dict(value=health,collected=True)
        # Neither source non-exposure nor host constructor RETURN establishes
        # the question's final runner/count/combination consumption requirement.
        observations['runner_consumption_verified']=dict(value=None,collected=False)
        if self.include_count_and_combination:
            from .sglang_reuse_a_sampling_conditions import review_sampling_required_conditions
            required=review_sampling_required_conditions(plan,review,expected=self.expected)
            review['required_conditions']=required
            if required['all_required_conditions_satisfied']:
                review['gaps']=[g for g in review['gaps'] if g!='actual_final_runner_consumption_source_required']
            observations['runner_consumption_verified']=dict(
                value=required['runner_consumption_verified_value'],
                collected=required['runner_consumption_verified_collected'])
        elif self.exposed_field_phase:
            from .sglang_reuse_a_sampling_exposure_conditions import review_sampling_exposed_conditions
            required=review_sampling_exposed_conditions(plan,review,expected=self.expected)
            review['exposed_required_conditions']=required
            observations['runner_consumption_verified']=dict(
                value=required['runner_consumption_verified_value'],
                collected=required['runner_consumption_verified_collected'])
            known=bool(required['verified_boundary_violations'])
            closed=required['all_exposed_phase_conditions_satisfied']
            observations['sglang_sampling_policy_boundary_failure']=dict(
                value=known if known or closed else None,collected=known or closed)
        attempted=bool(trials);normal_ok=bool(normal) and all(v=='pass' for v in normal.values())
        workdir=Path(workdir);workdir.mkdir(parents=True,exist_ok=True);path=workdir/'sglang_sampling_trials.review.json'
        with path.open('xb') as stream:stream.write(canonical_json(review))
        phases=[{'boundary'},{'single-invalid'},{'parallel-normal','normal-after'}]
        challenges=[]
        for i,step in enumerate(check.challenge_steps):
            names=[n for n,c in plan.cases.items() if i<len(phases) and c['role'] in phases[i]]
            challenges.append(dict(step=step,attempted=bool(names) and all(n in by_id for n in names)))
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin,local_example=self.local_example),
            normal_control=dict(attempted=attempted,succeeded=True if normal_ok else None),
            challenges=challenges,
            observations=observations,artifacts=[DraftArtifact(name=path.name,path=path,collector=self.version)],
            config=dict(scope_sha256=plan.scope_sha,policy_values_sha256=plan.policy_sha,
                route_probe_sha256=plan.probe['probe_sha256'],review_sha256=sha256_hex(canonical_json(review)),
                scope='selected current strict Gateway route only',requests_sent_by_this_sink=False),
            abort_reason=error,started_at=started,finished_at=utcnow())


def factory(executor, config):
    """Read-only saved originals. JSON cannot manufacture a source capture."""
    from guard.adapters.vllm_file_read_sensor import dependency
    live='sglang_owned_sampling_live_trials'
    if type(config) is dict and set(config)=={live}:
        selected=config[live]
        keys={'scope','policy_values_sha256','model_alias','policy_original','installed_gateway_files','expected','collector','local_example'}
        if (executor!='sampling_validation' or type(selected) is not dict or not keys<=set(selected) or not set(selected)<=keys|{'include_count_and_combination','target_identity','exposed_field_phase','policy_validator','gateway_image','sampling_inputs'}
                or type(selected['collector']) is not SglangReuseASamplingTrialCollector or type(selected['local_example']) is not bool
                or selected.get('sampling_inputs') is not None and type(selected['sampling_inputs']) is not dict):
            raise ValueError('SGLANG_SAMPLING_LIVE_CONFIGURATION_INVALID')
        return SglangReuseASamplingTrialsExecutor(**selected)
    key='sglang_owned_sampling_trials'
    if (executor!='sampling_validation' or type(config) is not dict or set(config)!={key}
            or type(config[key]) is not dict or set(config[key])!={'scope','policy_values_sha256',
                'model_alias','expected','policy_original','gateway_originals','case_originals'}):
        raise ValueError('SGLANG_SAMPLING_SAVED_CONFIGURATION_INVALID')
    selected=config[key]
    def read(spec):
        if type(spec) is not dict or set(spec)!={'path','sha256'} or not _hash(spec['sha256']):
            raise ValueError('SGLANG_SAMPLING_ORIGINAL_REFERENCE_INVALID')
        return dependency(spec['path'],spec['sha256'])
    if (type(selected['gateway_originals']) is not dict or type(selected['case_originals']) is not dict
            or len(selected['case_originals'])>256):
        raise ValueError('SGLANG_SAMPLING_SAVED_CONFIGURATION_INVALID')
    gateway={name:read(spec) for name,spec in selected['gateway_originals'].items()}
    originals={name:SglangReuseASamplingOriginal(read(spec)) for name,spec in selected['case_originals'].items()}
    return SglangReuseASamplingTrialsExecutor(selected['scope'],policy_values_sha256=selected['policy_values_sha256'],
        model_alias=selected['model_alias'],policy_original=read(selected['policy_original']),
        installed_gateway_files=gateway,expected=selected['expected'],collector=lambda plan:originals)
