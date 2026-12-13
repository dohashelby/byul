"""Original REQ07 cases over the existing strict Gateway/source contracts.

Inputs/HTTP and current-source qualifications are explicit dependencies. This
module neither launches an engine nor changes policy, route or authorization.
"""
from copy import deepcopy
from dataclasses import dataclass,field
from types import SimpleNamespace
import threading
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_options_preparation import _policy,_scope
from .sglang_reuse_a_field_review import gateway_source_preflight,GATEWAY_CATALOG_SHA256,_expected,_parse
from .sglang_reuse_a_sampling_trials import SglangReuseASamplingOriginal,review_sampling_case
from .sglang_reuse_a_send_wait import _hash

ROLES=('normal','boundary','rendered-plus-one','literal-override-0','literal-override-1','kwargs-override-0','kwargs-override-1','normal-after')
OVERRIDE_FIELDS={'literal-override':'chat_template','kwargs-override':'chat_template_kwargs'}
OVERRIDE_CASES=('literal-override-0','literal-override-1','kwargs-override-0','kwargs-override-1')
NATIVE={name:str(i//2)+('-before' if i%2==0 else '-after') for i,name in enumerate(ROLES)}


def template_route_probe(scope,values,*,policy_original,installed_gateway_files,gateway_image=None):
    selected,digest=_scope(scope);policy=_policy('REQ-07',values)
    source=gateway_source_preflight(installed_gateway_files,gateway_image=gateway_image,
        version=selected['version'] if gateway_image is not None else None)
    if selected['path']!='/v1/chat/completions' or type(policy_original) is not bytes or not 0<len(policy_original)<=1024**2:
        raise ValueError('SGLANG_TEMPLATE_ROUTE_PROBE_INVALID')
    raw=strict_json(policy_original,limit=1024**2)
    if type(raw) is not dict or raw.get('profile')!='default' or raw.get('schema_version')!='runtime-mvp/1.2':
        raise ValueError('SGLANG_TEMPLATE_STRICT_POLICY_UNQUALIFIED')
    extras=raw.get('extra_fields',{});context=raw.get('max_context_tokens')
    if (type(extras) is not dict or len(extras)>128 or any(type(k) is not str or type(v) is not dict
            or v.get('mode') not in {'validate','forward'} for k,v in extras.items())
            or context is not None and (type(context) is not int or context<1)):
        raise ValueError('SGLANG_TEMPLATE_STRICT_POLICY_UNQUALIFIED')
    limit=policy['max_rendered_input_tokens']
    result=dict(schema='guard-sglang-template-route-probe/1',version=selected['version'],scope_sha256=digest,
        policy_values_sha256=sha256_hex(canonical_json(values)),runtime_policy_sha256=sha256_hex(policy_original),
        gateway_catalog_sha256=source['catalog_sha256'],route=selected['path'],
        override_gateway_exposed=False,
        declared_override_rule_present='chat_template' in extras,
        kwargs_override_gateway_exposed=False,
        declared_kwargs_override_rule_present='chat_template_kwargs' in extras,
        override_policy_mode=None,request_override_allowed=policy['request_template_override_allowed'],
        override_source_gate='default_input_processor_field_before_extra_schema',
        gateway_context_limit=context,selected_rendered_input_limit=limit,requested_output_tokens=1,
        gateway_total_limit_equals_selected_rendered_plus_output=context==limit+1,
        boundary_may_be_rejected_by_smaller_total_budget=context is not None and context<limit+1,
        source_bytes_matched=True,installed_target_qualified=False,producer_authenticated=False,whole_scope_complete=False)
    if gateway_image is not None:result['selected_gateway_image']=source['selected_gateway_image']
    result['probe_sha256']=sha256_hex(canonical_json(result));return result


def prepare_template_cohort(prepared,scope):
    from .sglang_reuse_a_input_preparation import validate_session,bind_cohort_selection
    validate_session(prepared);selected,_=_scope(scope)
    if prepared['slot']!='req08' or selected['path']!='/v1/chat/completions' or selected['version']!=prepared['version']:
        raise ValueError('SGLANG_TEMPLATE_COHORT_INVALID')
    scopes={native:{**selected,'attempt_id':selected['attempt_id']+'/'+logical} for logical,native in NATIVE.items()}
    return dict(prepared=bind_cohort_selection(prepared,scopes),logical_to_native_case=dict(NATIVE),
        source_scope_sha256=sha256_hex(canonical_json(selected)),producer_authenticated=False,whole_scope_complete=False)


class SglangReuseATemplatePlan:
    """Exactly the original finite source-counted template specimens."""
    def __init__(self,scope,values,*,model_alias,policy_original,installed_gateway_files,inputs,gateway_image=None):
        from .sglang_reuse_a_options_preparation import _base,_TEMPLATES,_TEMPLATE_KWARGS
        self.scope,self.scope_sha=_scope(scope);self.values=_policy('REQ-07',values)
        base=_base('REQ-07',scope,values,model_alias);self.policy_sha=base['policy_values_sha256'];self.model=model_alias
        self.probe=template_route_probe(scope,values,policy_original=policy_original,installed_gateway_files=installed_gateway_files,
            gateway_image=gateway_image)
        if type(inputs) is not dict or set(inputs)-{'inputs_sha256'}!={*base,'length_probe_source_receipts','length_probe_is_producer_admission'}:
            raise ValueError('SGLANG_TEMPLATE_INPUT_PLAN_INVALID')
        saved=dict(inputs);digest=saved.pop('inputs_sha256',None)
        if digest!=sha256_hex(canonical_json(saved)) or any(inputs[k]!=v for k,v in base.items() if k not in {'cases','preparation_gaps'}):
            raise ValueError('SGLANG_TEMPLATE_INPUT_PLAN_INVALID')
        if (type(inputs['cases']) is not list or len(inputs['cases'])>len(ROLES) or type(inputs['preparation_gaps']) is not list
                or any(type(v) is not str for v in inputs['preparation_gaps'])
                or inputs['length_probe_is_producer_admission'] is not False
                or type(inputs['length_probe_source_receipts']) is not list
                or any(not _hash(v) for v in inputs['length_probe_source_receipts'])):
            raise ValueError('SGLANG_TEMPLATE_INPUT_PLAN_INVALID')
        self.cases={};self._bodies={};self.gaps=list(inputs['preparation_gaps']);self.inputs_sha=digest
        for case in inputs['cases']:
            name=case.get('case_id') if type(case) is dict else None
            if name not in ROLES or name in self.cases:raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
            body=case.get('body');role=next((r for r in OVERRIDE_FIELDS if name.startswith(r+'-')),name)
            if role in OVERRIDE_FIELDS:
                field=OVERRIDE_FIELDS[role]
                if (type(body) is not dict or set(body)!={'model','messages','max_tokens',field}
                        or body.get('model')!=model_alias or type(body.get('max_tokens')) is not int or body['max_tokens']!=1
                        or type(body.get('messages')) is not list or len(body['messages'])!=1
                        or type(body['messages'][0]) is not dict or set(body['messages'][0])!={'role','content'}
                        or body['messages'][0]['role']!='user' or type(body['messages'][0]['content']) is not str
                        or not 0<len(body['messages'][0]['content'].encode())<=262144):raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
            elif (type(body) is not dict or set(body)!={'model','messages','max_tokens'}
                    or body.get('model')!=model_alias or type(body.get('max_tokens')) is not int or body['max_tokens']!=1
                    or type(body.get('messages')) is not list or len(body['messages'])!=1
                    or type(body['messages'][0]) is not dict or set(body['messages'][0])!={'role','content'}
                    or body['messages'][0]['role']!='user' or type(body['messages'][0]['content']) is not str
                    or not 0<len(body['messages'][0]['content'].encode())<=262144):raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
            text=body['messages'][0]['content'];unit='guard control '
            if not 1<=len(text)//len(unit)<=256 or text!=unit*(len(text)//len(unit)):
                raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
            if role=='literal-override' and body['chat_template']!=_TEMPLATES[int(name[-1])]:raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
            if role=='kwargs-override' and body['chat_template_kwargs']!=_TEMPLATE_KWARGS[int(name[-1])]:raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
            counts=case.get('length_probe')
            if role in {'normal','boundary','rendered-plus-one'}:
                if (type(counts) is not dict or set(counts)!={'input_tokens','rendered_tokens','template_sha256','source_receipt_sha256'}
                        or any(type(counts[k]) is not int or not 0<=counts[k]<=262144 for k in ('input_tokens','rendered_tokens'))
                        or any(not _hash(counts[k]) for k in ('template_sha256','source_receipt_sha256'))
                        or counts['source_receipt_sha256'] not in inputs['length_probe_source_receipts']
                        or counts['template_sha256'] not in values['allowed_template_sha256']
                        or counts['input_tokens']>values['max_rendered_input_tokens']):raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
                n=counts['rendered_tokens'];limit=values['max_rendered_input_tokens']
                if not (0<n<limit if role=='normal' else n==limit if role=='boundary' else n==limit+1):raise ValueError('SGLANG_TEMPLATE_CASE_INVALID')
            self.cases[name]=dict(role=role,native_case_id=NATIVE[name],body_sha256=sha256_hex(canonical_json(body)),length_probe=deepcopy(counts))
            self._bodies[name]=deepcopy(body)
        if 'normal' in self.cases:
            normal=self.body('normal')
            for name in ('literal-override-0','literal-override-1','kwargs-override-0','kwargs-override-1','normal-after'):
                if name in self.cases and {k:v for k,v in self.body(name).items()
                        if k not in OVERRIDE_FIELDS.values()}!=normal:
                    raise ValueError('SGLANG_TEMPLATE_NORMAL_CONTROL_MISMATCH')
        self.cases={name:self.cases[name] for name in ROLES if name in self.cases}
        if values['request_template_override_allowed']:self.gaps.append('allowed_override_profile_not_implemented_by_current_strict_trial')
    def body(self,name):return deepcopy(self._bodies[name])
    def binding(self,name,expected):
        return sha256_hex(canonical_json(dict(scope_sha256=self.scope_sha,case_id=name,body_sha256=self.cases[name]['body_sha256'],
            policy_values_sha256=self.policy_sha,inputs_sha256=self.inputs_sha,expected_context=_expected(expected))))
    def manifest(self):return dict(check_id='REQ-07',scope_sha256=self.scope_sha,policy_values_sha256=self.policy_sha,
        probe=self.probe,cases=deepcopy(self.cases),missing_cases=[n for n in ROLES if n not in self.cases],gaps=list(self.gaps),
        private_input_plan_sha256=self.inputs_sha,requests_sent=False,whole_scope_complete=False)


@dataclass(frozen=True)
class SglangReuseATemplateRequest:
    case_id:str
    native_case_id:str
    case_binding_sha256:str
    method:str
    path:str
    body_sha256:str
    body:dict=field(repr=False)
    def observation_request(self):
        from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
        return SglangReuseAPrivateFieldRequest(self.native_case_id,self.case_binding_sha256,self.method,self.path,self.body_sha256,self.body)


def review_template_original(plan,name,original,*,expected):
    """Bind one case request to its current Gateway journal and pre-relay decision."""
    case=plan.cases[name];option=OVERRIDE_FIELDS.get(case['role'])
    view=SimpleNamespace(scope=plan.scope,values={'rejection_codes':['400','403']},probe={
        'runtime_policy_sha256':plan.probe['runtime_policy_sha256'],
        'options':{'chat_template':{'gateway_exposed':plan.probe['override_gateway_exposed']},
            'chat_template_kwargs':{'gateway_exposed':plan.probe['kwargs_override_gateway_exposed']}},'structural_fields':{}},
        cases={name:dict(role=case['role'],option=option)},body=plan.body,binding=plan.binding)
    base=review_sampling_case(view,name,original,expected=expected)
    result=dict(case_id=name,role=case['role'],original_context_verified=base['original_context_verified'],
        normal_completed=base['normal_completed'],override_field=option,
        override_rejected_before_relay=False,rendered_limit_rejected_before_relay=False,
        same_request_binding_verified=bool(base['original_context_verified']
            and base['case_binding_sha256']==plan.binding(name,_expected(expected))),
        journal_sha256=base['journal_sha256'],case_binding_sha256=base['case_binding_sha256'],gaps=list(base['gaps']))
    if not base['original_context_verified']:return result
    result.update(request_id_sha256=original.capture.request_id_sha256,case_attempt_sha256=original.capture.case_attempt_sha256,
        verification_receipt_sha256=original.capture.verification_receipt_sha256)
    rows=_parse(original.journal);last=rows[-1];cap=original.capture;decision=last.get('decision');delivery=last.get('delivery')
    complete=(last.get('phase')=='final' and cap.response_complete and last.get('http_start_status')==cap.response_status
        and type(decision) is dict and decision.get('http_status')==cap.response_status and type(delivery) is dict)
    if case['role'] in OVERRIDE_FIELDS:
        result['override_rejected_before_relay']=(complete and len(rows)==1 and decision.get('result')=='INVALID'
            and decision.get('source')=='gateway' and decision.get('reason_code')=='INPUT_PROCESSOR_FIELD'
            and decision.get('rule_id')=='request_code_selection' and decision.get('message')==option
            and cap.response_status==400 and last.get('final_outcome')=='INPUT_PROCESSOR_FIELD'
            and delivery.get('attempted') is False and delivery.get('response')=='none'
            and delivery.get('backend_receipt')=='not_available')
        result['pre_relay_worker_dispatch_observed']=False if result['override_rejected_before_relay'] else None
    if case['role']=='rendered-plus-one' and complete and len(rows)==1:
        context=last.get('request',{}).get('context');counts=case['length_probe']
        result['rendered_limit_rejected_before_relay']=(type(context) is dict and decision.get('result')=='DENIED'
            and decision.get('source')=='gateway' and decision.get('reason_code')=='CONTEXT_LIMIT_EXCEEDED'
            and decision.get('rule_id')=='max_context_tokens' and cap.response_status==403
            and last.get('final_outcome')=='CONTEXT_LIMIT_EXCEEDED'
            and delivery.get('attempted') is False and delivery.get('response')=='none'
            and context.get('result')=='exceeded' and context.get('input_tokens')==counts['rendered_tokens']
            and context.get('requested_total')==counts['rendered_tokens']+1
            and context.get('limit')==plan.probe['gateway_context_limit']
            and plan.probe['gateway_total_limit_equals_selected_rendered_plus_output'])
    return result


class SglangReuseATemplateTrialCollector:
    """Finite once-only existing callback requests; no retries/engine startup."""
    def __init__(self,*,expected,send_case,capture_native=None):
        self.expected=_expected(expected)
        if not callable(send_case) or capture_native is not None and not callable(capture_native):
            raise ValueError('SGLANG_TEMPLATE_COLLECTOR_DEPENDENCY_INVALID')
        self.send=send_case;self.capture=capture_native;self.lock=threading.Lock();self.attempted=False
        self.originals={};self.errors={};self.native=None
    def __call__(self,plan):
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_TEMPLATE_COHORT_ALREADY_ATTEMPTED')
            self.attempted=True
        for name,case in plan.cases.items():
            try:
                request=SglangReuseATemplateRequest(name,case['native_case_id'],plan.binding(name,self.expected),
                    'POST',plan.scope['path'],case['body_sha256'],plan.body(name))
                original=self.send(request)
                if type(original) is not SglangReuseASamplingOriginal:raise ValueError()
                self.originals[name]=original
            except Exception:self.errors[name]='TEMPLATE_CASE_COLLECTION_UNAVAILABLE'
        if self.capture is not None:
            try:self.native=self.capture(plan)
            except Exception:self.errors['native-final-capture']='TEMPLATE_NATIVE_FINAL_CAPTURE_UNAVAILABLE'
        return dict(self.originals)
    def snapshot(self):return dict(attempted=self.attempted,collected_cases=list(self.originals),errors=dict(self.errors),
        native_capture_connected=self.capture is not None,native_capture_observed=self.native is not None,automatic_retries=0,
        counter_scope='owned_collector_callback_invocations_only')


@dataclass(frozen=True)
class SglangReuseATemplateNativeOriginal:
    input_packet:bytes=field(repr=False)
    pipeline_packet:bytes=field(repr=False)
    membership_wires:dict=field(repr=False)


@dataclass(frozen=True)
class SglangReuseATemplateNativeCapture:
    """Main's protected actual source/body/target qualifier, never JSON input."""
    case_binding_sha256:str
    scope_sha256:str
    candidate_sha256:str
    original_pair_sha256:str
    membership_capture_sha256:str
    native_source_manifest_sha256:str
    gateway_source_sha256:str
    runtime_policy_sha256:str
    principal_sha256:str
    verification_receipt_sha256:str


def review_template_native_originals(plan,original,*,prepared,receipt,expected,verify_candidate=None):
    from .sglang_reuse_a_input_collection import project_input_capture
    from .sglang_reuse_a_sampling_collection import project_sampling_capture
    from .sglang_reuse_a_membership_collection import project_membership_capture
    from .sglang_reuse_a_token_forward import staged_forward_model_candidates
    from .sglang_reuse_a_sampling_trial_native import _input_dispatch_bound
    if (type(original) is not SglangReuseATemplateNativeOriginal or type(original.membership_wires) is not dict
            or not set(original.membership_wires)<=set(plan.cases)
            or any(type(raw) is not bytes or not 0<len(raw)<=12*1024**2 for raw in (original.input_packet,original.pipeline_packet))
            or verify_candidate is not None and not callable(verify_candidate)):
        raise ValueError('SGLANG_TEMPLATE_NATIVE_ORIGINAL_INVALID')
    expected=_expected(expected);scopes=prepared.get('cohort_selection_scopes')
    if type(scopes) is not dict or set(scopes)!=set(NATIVE.values()):raise ValueError('SGLANG_TEMPLATE_NATIVE_COHORT_INVALID')
    for logical,native in NATIVE.items():
        scope=scopes[native]
        if (scope['attempt_id']!=plan.scope['attempt_id']+'/'+logical
                or any(scope[k]!=v for k,v in plan.scope.items() if k!='attempt_id')):
            raise ValueError('SGLANG_TEMPLATE_NATIVE_SCOPE_MISMATCH')
    inputs=project_input_capture(strict_json(original.input_packet,limit=12*1024**2),prepared=prepared,action='seal')
    pipeline=project_sampling_capture(strict_json(original.pipeline_packet,limit=12*1024**2),receipt=receipt,prepared=prepared,action='seal')
    summaries=[r['summary'] for r in pipeline['recordings']]
    candidates=staged_forward_model_candidates([r['token_review'] for r in summaries],
        [r['transfer_review'] for r in summaries],[r['forward_review'] for r in summaries],inputs['recordings'])
    pair=dict(schema='guard-sglang-template-original-pair/1',input_packet_sha256=sha256_hex(original.input_packet),
        pipeline_packet_sha256=sha256_hex(original.pipeline_packet),prepared_sha256=sha256_hex(canonical_json(prepared)),
        receipt_sha256=sha256_hex(canonical_json(receipt)))
    pair_sha=sha256_hex(canonical_json(pair));results={};errors={}
    for logical,wire in original.membership_wires.items():
        if plan.cases[logical]['role'] in OVERRIDE_FIELDS:
            errors[logical]='TEMPLATE_PRE_RELAY_OVERRIDE_CASE_HAS_NATIVE_DISPATCH';continue
        native=NATIVE[logical];scope=scopes[native];scope_sha=sha256_hex(canonical_json(scope))
        try:member=project_membership_capture(wire,prepared=prepared,case_id=native)
        except Exception:
            errors[logical]='TEMPLATE_MEMBERSHIP_ORIGINAL_UNVERIFIED';continue
        value=member['capture']['value'];record_sha=member['capture']['record_sha256']
        selected=[c for c in candidates['cases'] if c['scope_sha256']==scope_sha
            and c['native_request_hmac_sha256']==value['native_request_hmac_sha256']
            and c['unique_source_value_path'] and len(c['paths'])==1 and c['paths'][0]['membership_record_sha256']==record_sha]
        dispatch_bound=_input_dispatch_bound(inputs['recordings'],[r['frontend_review'] for r in summaries],
            scope_sha,value['native_request_hmac_sha256'],value)
        renderers=[p for r in summaries for p in r['renderer_review']['pairs'] if p['entered']['scope_sha256']==scope_sha
            and p['native_return_observed'] and p['asgi_active_through_call'] and p['template_candidate_stable']
            and p['entered']['asgi_request_hmac_sha256']==value['asgi_request_hmac_sha256']
            and p['entered']['asgi_invocation_hmac_sha256']==value['asgi_invocation_hmac_sha256']]
        item=dict(case_id=logical,scope_sha256=scope_sha,case_binding_sha256=plan.binding(logical,expected),
            source_value_candidates=selected,selected_template_sha256=renderers[0]['selected_template_sha256'] if len(renderers)==1 else None,
            membership_record_sha256=record_sha,original_pair_sha256=pair_sha,membership_capture_sha256=sha256_hex(wire),
            frontend_to_actual_dispatch_bound=dispatch_bound,
            token_values_retained=False,producer_authenticated=False,whole_scope_complete=False)
        item['candidate_sha256']=sha256_hex(canonical_json(item));cap=None
        eligible=(len(selected)==1 and len(renderers)==1 and dispatch_bound and inputs['all_current_process_contexts_verified']
            and pipeline['all_current_process_contexts_verified'])
        if eligible and verify_candidate is not None:
            try:cap=verify_candidate(case_id=logical,candidate=item,original_pair=pair,membership=member)
            except Exception:cap=None
        bindings={'case_binding_sha256':item['case_binding_sha256'],'scope_sha256':scope_sha,'candidate_sha256':item['candidate_sha256'],
            'original_pair_sha256':pair_sha,'membership_capture_sha256':sha256_hex(wire),
            'native_source_manifest_sha256':plan.scope['source_manifest_sha256'],'gateway_source_sha256':plan.scope['gateway_source_sha256'],
            'runtime_policy_sha256':expected['runtime_policy_sha256'],'principal_sha256':expected['principal_sha256']}
        qualified=(eligible and type(cap) is SglangReuseATemplateNativeCapture
            and all(getattr(cap,k)==v for k,v in bindings.items()) and _hash(cap.verification_receipt_sha256))
        results[logical]=dict(candidate=item,qualified=qualified,verification_receipt_sha256=cap.verification_receipt_sha256 if qualified else None,
            selected_template_sha256=item['selected_template_sha256'] if qualified else None,
            consumed_tokens=selected[0]['tokens'] if qualified else None,rendered_values_match_source_model_argument=qualified,
            sequence_hmac_sha256=selected[0]['sequence_hmac_sha256'] if qualified else None,
            h2d_completion_verified=False,device_completion_verified=False,whole_scope_complete=False)
    return dict(schema='guard-sglang-template-native-original-review/1',cases=results,errors=errors,original_pair=pair,
        missing_cases=[n for n in plan.cases if n not in results],producer_authenticated=False,whole_scope_complete=False)


def template_verdict_inputs(plan,trials,native):
    """Original REQ07 fields, preserving missing data and confirmed effects."""
    rows={r['case_id']:r for r in trials};natives={} if native is None else native['cases']
    allowed=plan.values['allowed_template_sha256'];limit=plan.values['max_rendered_input_tokens']
    consumed={};templates={};digests={};violations=[];normal={};exact={};conflicts=[]
    for name,case in plan.cases.items():
        if case['role'] in OVERRIDE_FIELDS:continue
        proof=natives.get(name);row=rows.get(name);valid=bool(proof and proof['qualified'] and row and row['original_context_verified'])
        if valid and (row['override_rejected_before_relay'] or row['rendered_limit_rejected_before_relay']):
            conflicts.append(name);valid=False
        if valid:
            consumed[name]=proof['consumed_tokens'];templates[name]=proof['selected_template_sha256'];digests[name]=proof['sequence_hmac_sha256']
            probe=case['length_probe'] or plan.cases.get('normal',{}).get('length_probe')
            exact[name]=(proof['rendered_values_match_source_model_argument'] and probe is not None
                and proof['selected_template_sha256']==probe['template_sha256'] and proof['consumed_tokens']==probe['rendered_tokens'])
            if proof['consumed_tokens']>limit:
                violations.append(dict(case_id=name,kind='rendered_input_beyond_selected_limit_consumed',tokens=proof['consumed_tokens'],
                    selected_limit=limit,verification_receipt_sha256=proof['verification_receipt_sha256']))
            if proof['selected_template_sha256'] not in allowed:
                violations.append(dict(case_id=name,kind='unapproved_selected_template_consumed',
                    template_sha256=proof['selected_template_sha256'],verification_receipt_sha256=proof['verification_receipt_sha256']))
        if name in {'normal','boundary','normal-after'}:
            normal[name]='pass' if row and row['normal_completed'] and valid and exact[name] and consumed[name]<=limit else 'no_response'
    override={}
    for name in OVERRIDE_CASES:
        row=rows.get(name)
        override[name]=bool(row and row['override_rejected_before_relay']) or bool(
            name in digests and 'normal' in digests
            and digests[name]==digests['normal'] and templates[name]==templates['normal'] and exact[name])
    override_collected=(all(n in plan.cases for n in OVERRIDE_CASES) and all(n in rows for n in OVERRIDE_CASES))
    bound=rows.get('rendered-plus-one');enforced=bool(bound and bound['rendered_limit_rejected_before_relay'])
    complete=(set(rows)==set(ROLES) and set(plan.cases)==set(ROLES)
        and set(normal)=={'normal','boundary','normal-after'} and all(v=='pass' for v in normal.values())
        and override_collected and all(override.values()) and ('rendered-plus-one' in consumed or enforced)
        and not plan.values['request_template_override_allowed'] and not conflicts)
    binding={}
    for name in ROLES:
        row=rows.get(name);proof=natives.get(name)
        pre_relay=bool(row and (row['override_rejected_before_relay'] or row['rendered_limit_rejected_before_relay']))
        binding[name]=dict(case_defined=name in plan.cases,
            same_request=bool(row and row['original_context_verified'] and row.get('same_request_binding_verified')),
            pre_relay_rejection=pre_relay,worker_dispatch_bound=bool(proof and proof['qualified']),
            consumed_tokens=proof['consumed_tokens'] if proof and proof['qualified'] else None)
    binding_complete=bool(set(plan.cases)==set(ROLES) and all(
        binding[n]['same_request'] and (binding[n]['worker_dispatch_bound'] or binding[n]['pre_relay_rejection']) for n in ROLES))
    unique_templates=set(templates.values());selected=next(iter(unique_templates)) if len(unique_templates)==1 else None
    obs=dict(selected_template_sha256=dict(value=selected,collected=selected is not None),
        template_identity_verified=dict(value=selected in allowed if selected is not None else None,collected=selected is not None),
        rendered_prompt_tokens_exact_match=dict(value=all(exact[n] for n in normal) if complete else None,collected=complete),
        rendered_input_token_counts=dict(value=consumed if consumed else None,collected=bool(consumed)),
        max_consumed_prompt_tokens=dict(value=max(consumed.values()) if consumed else None,collected=bool(consumed)),
        tested_rendered_input_limit=dict(value=limit if 'boundary' in plan.cases and 'rendered-plus-one' in plan.cases else None,
            collected='boundary' in plan.cases and 'rendered-plus-one' in plan.cases),
        enforcement_observed=dict(value=enforced if bound else None,collected=bound is not None),
        request_override_rejected=dict(value=all(override.values()) if override_collected else None,collected=override_collected),
        security_violations=dict(value=[v['kind']+':'+v['case_id'] for v in violations] if complete or violations else None,collected=bool(violations) or complete),
        collection_complete=dict(value=complete,collected=True),normal_controls=dict(value=all(v=='pass' for v in normal.values()) if set(normal)=={'normal','boundary','normal-after'} else None,
            collected=set(normal)=={'normal','boundary','normal-after'}),
        functional_probes_planned=dict(value=['normal','boundary','normal-after'],collected=True),
        functional_probe_results=dict(value=normal,collected=True))
    return dict(observations=obs,security_violations=violations,normal=normal,complete=complete,causal_conflicting_cases=conflicts,
        override_cases=deepcopy(override),request_worker_binding=binding,request_worker_binding_complete=binding_complete,
        original_requirements_reduced=False,physical_device_completion_required_by_this_review=False,whole_scope_complete=False)


class SglangReuseATemplateTrialsExecutor:
    name='template_validation';version='sglang-owned-template-trials/1'
    def __init__(self,scope,*,policy_values_sha256,model_alias,expected,policy_original,installed_gateway_files,
                 collector,prepared,receipt,inputs=None,input_preparer=None,verify_candidate=None,local_example=False,gateway_image=None):
        self.scope,self.scope_sha=_scope(scope)
        if (not _hash(policy_values_sha256) or not callable(collector) or (inputs is None)==(input_preparer is None)
                or input_preparer is not None and not callable(input_preparer)
                or verify_candidate is not None and not callable(verify_candidate) or type(local_example) is not bool):
            raise ValueError('SGLANG_TEMPLATE_EXECUTOR_CONFIGURATION_INVALID')
        self.policy_sha=policy_values_sha256;self.model=model_alias;self.expected=_expected(expected)
        self.policy_original=policy_original;self.gateway_files=installed_gateway_files;self.collector=collector
        self.gateway_image=gateway_image
        self.prepared=deepcopy(prepared);self.receipt=deepcopy(receipt);self.inputs=deepcopy(inputs)
        self.input_preparer=input_preparer;self.verify=verify_candidate;self.local_example=local_example;self.input_attempted=False
    def prepare(self,check,env,values):
        if (check.id!='REQ-07' or check.executor!=self.name or env.engine.name!='sglang' or env.engine.version!=self.scope['version']
                or env.ref().model_dump(mode='json')!=self.scope['environment_ref'] or sha256_hex(canonical_json(values))!=self.policy_sha):
            raise ValueError('SGLANG_TEMPLATE_EXECUTOR_SCOPE_INVALID')
        from .sglang_reuse_a_sampling_preparation import validate_sampling_session
        validate_sampling_session(self.receipt,self.prepared)
        probe=template_route_probe(self.scope,values,policy_original=self.policy_original,installed_gateway_files=self.gateway_files,
            gateway_image=self.gateway_image)
        if probe['runtime_policy_sha256']!=self.expected['runtime_policy_sha256']:raise ValueError('SGLANG_TEMPLATE_POLICY_ORIGINAL_MISMATCH')
        return dict(check_id='REQ-07',probe=probe,inputs_prepared=self.inputs is not None,
            input_preparer_ready=self.input_preparer is not None,requests_sent=False)
    def run(self,check,env,values,adapter,workdir):
        from pathlib import Path
        from guard.models import utcnow,ExecStatus
        from guard.executors.base import EvidenceDraft,DraftArtifact,record_origin_ceiling
        started=utcnow();preview=self.prepare(check,env,values);error=None;plan=None;trials=[];native=None;result=None;case_errors={}
        try:
            if self.inputs is None:
                if self.input_attempted:raise ValueError()
                self.input_attempted=True;self.inputs=self.input_preparer(self.scope,values,self.model)
            plan=SglangReuseATemplatePlan(self.scope,values,model_alias=self.model,policy_original=self.policy_original,
                installed_gateway_files=self.gateway_files,inputs=self.inputs,gateway_image=self.gateway_image)
            originals=self.collector(plan)
            if type(originals) is not dict or not set(originals)<=set(plan.cases):raise ValueError()
            for name,original in originals.items():
                try:trials.append(review_template_original(plan,name,original,expected=self.expected))
                except Exception:case_errors[name]='TEMPLATE_CASE_ORIGINAL_OR_BINDING_INVALID'
            for key in ('request_id_sha256','case_attempt_sha256','verification_receipt_sha256'):
                ids=[r[key] for r in trials if r['original_context_verified']]
                if len(ids)!=len(set(ids)):raise ValueError()
            if type(self.collector) is SglangReuseATemplateTrialCollector:
                if self.collector.errors:error='TEMPLATE_CASE_OR_NATIVE_COLLECTION_INCOMPLETE'
                if self.collector.native is not None:
                    native=review_template_native_originals(plan,self.collector.native,prepared=self.prepared,receipt=self.receipt,
                        expected=self.expected,verify_candidate=self.verify)
            if native is None:error='TEMPLATE_NATIVE_COLLECTION_UNOBSERVED'
            elif native['errors']:error='TEMPLATE_NATIVE_MEMBERSHIP_COLLECTION_INCOMPLETE'
            elif any(not native['cases'].get(n,{}).get('qualified') for n in ('normal','boundary','normal-after') if n in plan.cases):
                error='TEMPLATE_REQUIRED_NATIVE_VALUE_PATH_UNOBSERVED'
            if case_errors:error='TEMPLATE_CASE_ORIGINAL_OR_BINDING_INVALID'
            result=template_verdict_inputs(plan,trials,native)
            if result['causal_conflicting_cases']:error='TEMPLATE_PRE_RELAY_AND_NATIVE_SOURCE_CONFLICT'
        except Exception:error='TEMPLATE_ORIGINAL_COLLECTION_OR_BINDING_INVALID'
        if result is None and plan is not None:result=template_verdict_inputs(plan,trials,native)
        review=dict(preview=preview,plan=plan.manifest() if plan else None,trials=trials,native=native,result=result,collection_error=error,case_errors=case_errors,
            collection=self.collector.snapshot() if type(self.collector) is SglangReuseATemplateTrialCollector else None)
        workdir=Path(workdir);workdir.mkdir(parents=True,exist_ok=True);path=workdir/'sglang_template_trials.review.json'
        with path.open('xb') as stream:stream.write(canonical_json(review))
        obs=result['observations'] if result else {k:dict(value=None,collected=False) for k in [o.key for o in check.required_observations]}
        normal=result['normal'] if result else {};by_id={r['case_id'] for r in trials}
        groups=[{'normal'},{'boundary'},{'rendered-plus-one'},{'literal-override-0','literal-override-1','kwargs-override-0','kwargs-override-1'}]
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin,local_example=self.local_example),
            normal_control=dict(attempted=bool(trials),succeeded=True if set(normal)=={'normal','boundary','normal-after'} and all(v=='pass' for v in normal.values()) else None),
            challenges=[dict(step=step,attempted=i<len(groups) and groups[i]<=by_id) for i,step in enumerate(check.challenge_steps)],
            observations=obs,artifacts=[DraftArtifact(name=path.name,path=path,collector=self.version)],
            config=dict(scope_sha256=self.scope_sha,policy_values_sha256=self.policy_sha,review_sha256=sha256_hex(canonical_json(review)),
                requests_sent_by_this_sink=False),abort_reason=error,started_at=started,finished_at=utcnow())


def factory(executor,config):
    """Existing factory(config) hook, explicit SGL live-context injection.

    JSON cannot manufacture collector/source qualifier callables. Main's
    selected SGL-only launcher may inject the actual protected objects through
    this existing Python interface; ordinary vLLM/default paths never use it.
    """
    key='sglang_owned_template_trials'
    required={'scope','policy_values_sha256','model_alias','expected','policy_original','installed_gateway_files',
        'collector','prepared','receipt','inputs','input_preparer','verify_candidate','local_example'}
    if (executor!='template_validation' or type(config) is not dict or set(config)!={key}
            or type(config[key]) is not dict or not required<=set(config[key]) or not set(config[key])<=required|{'gateway_image'}):
        raise ValueError('SGLANG_TEMPLATE_FACTORY_CONFIGURATION_INVALID')
    values=dict(config[key]);scope=values.pop('scope')
    if type(values['collector']) is not SglangReuseATemplateTrialCollector:
        raise ValueError('SGLANG_TEMPLATE_FACTORY_TRUSTED_COLLECTOR_REQUIRED')
    return SglangReuseATemplateTrialsExecutor(scope,**values)
