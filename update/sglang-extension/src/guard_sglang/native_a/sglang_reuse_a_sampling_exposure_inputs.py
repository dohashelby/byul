"""Finite actual-policy seed/stop phase over the unchanged sixteen-slot ABI.

The original validator is injected explicitly by the trusted host. It is never
an authority for installed source/authentication. Private bodies and decisions
must be independently checked against the actual live originals later.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan


def prepare_sampling_exposure_phase(scope,values,*,model_alias,policy_original,
                                    installed_gateway_files,policy_validator,gateway_image=None):
    if not callable(policy_validator):raise ValueError('SGLANG_SAMPLING_EXPOSURE_VALIDATOR_REQUIRED')
    plan=SglangReuseASamplingPlan(scope,values,model_alias=model_alias,policy_original=policy_original,
        installed_gateway_files=installed_gateway_files,gateway_image=gateway_image)
    policy=strict_json(policy_original,limit=1048576);extras=policy['extra_fields']
    if plan.scope['path']!='/v1/chat/completions' or not {'seed','stop'}<=set(plan.probe['exposed_extra_fields']):
        raise ValueError('SGLANG_SAMPLING_EXPOSURE_ROUTE_UNSUPPORTED')
    seed=extras['seed'];stop=extras['stop']
    if (set(seed)!={'mode','type','min','max'} or seed['mode']!='validate' or seed['type']!='integer'
            or type(seed['min']) is not int or type(seed['max']) is not int
            or not -(2**63)<=seed['min']<=seed['max']<2**63
            or set(stop)!={'mode','type','max_items','items'} or stop['mode']!='validate' or stop['type']!='array'
            or type(stop['max_items']) is not int or not 1<=stop['max_items']<=8
            or type(stop['items']) is not dict or set(stop['items'])!={'type','max_length'}
            or stop['items']['type']!='string' or type(stop['items']['max_length']) is not int
            or not 1<=stop['items']['max_length']<=256):
        raise ValueError('SGLANG_SAMPLING_EXPOSURE_LIMITS_UNSUPPORTED')
    # Both fixed sources check string-stop state before the output length cap.
    # One output token suffices for this input phase; no extra budget is needed.
    if type(policy.get('output_max_tokens')) is not int or policy['output_max_tokens']<1:
        raise ValueError('SGLANG_SAMPLING_EXPOSURE_OUTPUT_TRIAL_BLOCKED')
    base=dict(model=model_alias,max_tokens=1,messages=[dict(role='user',content='guard owned sampling control')])
    plan.cases={};plan._bodies={};plan.groups=[]
    def add(name,role,body,option=None,*,refusal=False,boundary=None):
        decision=policy_validator(deepcopy(body))
        result=getattr(decision,'result',None);status=getattr(decision,'http_status',None)
        if refusal:
            if (result!='INVALID' or type(status) is not int or str(status) not in values['rejection_codes']
                    or getattr(decision,'source',None)!='gateway'
                    or getattr(decision,'reason_code',None)!='INVALID_EXTRA_FIELD'
                    or type(getattr(decision,'message',None)) is not str):
                raise ValueError('SGLANG_SAMPLING_EXPOSURE_EXPECTED_POLICY_REFUSAL_UNVERIFIED')
        elif result!='ALLOWED' or type(status) is not int or status!=200:
            raise ValueError('SGLANG_SAMPLING_EXPOSURE_NORMAL_INPUT_UNVERIFIED')
        raw=canonical_json(body)
        if (type(policy.get('max_body_bytes')) is not int
                or len(raw)>min(4096,policy['max_body_bytes'])):
            raise ValueError('SGLANG_SAMPLING_EXPOSURE_BODY_BUDGET_EXCEEDED')
        case=dict(role=role,option=option,body_sha256=sha256_hex(raw))
        if boundary is not None:case['exposed_boundary']=boundary
        if refusal:
            case['expected_gateway_rejection']=dict(status=status,reason_code=decision.reason_code,
                rule_id=getattr(decision,'rule_id',None),message_sha256=sha256_hex(decision.message.encode()))
        plan.cases[name]=case;plan._bodies[name]=deepcopy(body)
    add('exposure-normal-before','normal',base)
    normal_seed=0 if seed['min']<=0<=seed['max'] else seed['min']
    for label,value in (('normal',normal_seed),('lower',seed['min']),('upper',seed['max'])):
        add('seed-'+label+'-boundary','boundary',{**base,'seed':value},'seed',boundary=label)
    for label,value in (('low',seed['min']-1),('high',seed['max']+1)):
        bad='seed-'+label+'-invalid';parallel='seed-'+label+'-parallel-normal'
        add(bad,'single-invalid',{**base,'seed':value},'seed',refusal=True)
        add(parallel,'parallel-normal',base,'seed');plan.groups.append((bad,parallel))
    add('seed-normal-after','normal-after',base,'seed')
    length=stop['items']['max_length'];count=stop['max_items']
    marker='sglang-owned-stop-'
    stop_values=[(marker+str(i)+'x'*length)[:length] for i in range(count)]
    add('stop-empty-boundary','boundary',{**base,'stop':[]},'stop',boundary='empty_list')
    add('stop-count-length-boundary','boundary',{**base,'stop':stop_values},'stop',boundary='count_and_character_length')
    for label,value in (('count',['x']*(count+1)),('length',['x'*(length+1)])):
        bad='stop-'+label+'-invalid';parallel='stop-'+label+'-parallel-normal'
        add(bad,'single-invalid',{**base,'stop':value},'stop',refusal=True)
        add(parallel,'parallel-normal',base,'stop');plan.groups.append((bad,parallel))
    add('stop-normal-after','normal-after',base,'stop')
    add('seed-stop-normal-combination','normal',{**base,'seed':normal_seed,'stop':stop_values})
    add('exposure-normal-final','normal-after',base)
    native=[name for name,c in plan.cases.items() if 'expected_gateway_rejection' not in c]
    if len(native)!=14 or len(native)>16:raise ValueError('SGLANG_SAMPLING_EXPOSURE_NATIVE_BOUND_EXCEEDED')
    for field in ('seed','stop'):
        plan.probe['options'][field]=dict(native_support='requires_actual_normalization_and_conditional_consumer',
            selected_policy=False,gateway_exposed=True,policy_mode='validate',
            constraint_scope='actual_additional_exposed_runtime_field')
    plan.probe.pop('probe_sha256');plan.probe['probe_sha256']=sha256_hex(canonical_json(plan.probe))
    plan.exposed_field_profile=dict(schema='guard-sglang-sampling-exposed-field-phase/1',fields=['seed','stop'],
        policy_original_sha256=sha256_hex(policy_original),seed_signed_integer_min=seed['min'],seed_signed_integer_max=seed['max'],
        stop_max_items=count,stop_max_characters=length,stop_length_unit='unicode_character_count',
        normal_output_token_trial_budget=1,native_case_count=len(native),existing_native_case_cap=16,
        case_metadata_sha256=sha256_hex(canonical_json(plan.cases)),
        original_core_phase_included=False,source_qualified=False,whole_scope_complete=False)
    plan.gaps=['seed_stop_actual_normalization_and_conditional_consumer_required','original_core_phase_not_included']
    return plan
