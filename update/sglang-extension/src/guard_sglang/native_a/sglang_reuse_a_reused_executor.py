"""REQ-08 current strict branch: prepared inputs -> originals -> original EVD.

No request/network/engine call, token content logging or untrusted JSON authority.
Main supplies the approved transport and existing protected source qualifiers.
Missing provenance stays uncollected; original rule_table and report are reused.
"""
from dataclasses import dataclass
from pathlib import Path

from guard.executors.base import EvidenceDraft,DraftArtifact,record_origin_ceiling
from guard.models import canonical_json,sha256_hex,ExecStatus,utcnow
from .sglang_reuse_a_field_inputs import prepare_field_inputs
from .sglang_reuse_a_field_review import case_binding,review_field_case,_expected
from .sglang_reuse_a_send_wait import _hash


def owned_token_fixture_preparer(scope,*,model_alias,expected_engine_window,send_control):
    """Prepare the own tokenizer input at field time, exactly once, via Main.

    send_control(request_spec) -> (private_response_bytes, protected_receipt).
    No transport is created here; no known/fake IDs or automatic retry exist.
    Actual source/target qualification remains required by the path capture.
    """
    from .sglang_reuse_a_field_inputs import tokenizer_control_request,token_fixture_from_original
    from .sglang_reuse_a_options_preparation import _scope
    selected,_=_scope(scope)
    if not callable(send_control) or type(expected_engine_window) is not int or not 1<expected_engine_window<2**31:
        raise ValueError('SGLANG_REUSED_TOKEN_PREPARER_INVALID')
    request=tokenizer_control_request(selected,model_alias=model_alias)
    attempted=False
    def prepare():
        nonlocal attempted
        if attempted:raise ValueError('SGLANG_REUSED_TOKEN_CONTROL_ALREADY_ATTEMPTED')
        attempted=True
        returned=send_control(request)
        if type(returned) is not tuple or len(returned)!=2:
            raise ValueError('SGLANG_REUSED_TOKEN_CONTROL_RESULT_INVALID')
        return token_fixture_from_original(returned[0],selected,model_alias=model_alias,receipt=returned[1],
                                           expected_engine_window=expected_engine_window)
    return prepare


@dataclass(frozen=True)
class SglangReuseAReusedPathCapture:
    """Current selected Gateway route/fields/policy + own tokenizer source proof.

    Native support, Gateway exposure and current policy are separate. This cap
    qualifies only the configured strict public endpoint field paths; it cannot
    establish that every native endpoint is exposed/blocked or declare NA.
    """
    scope_sha256: str
    field_paths_sha256: str
    gateway_source_sha256: str
    native_source_manifest_sha256: str
    runtime_policy_sha256: str
    principal_sha256: str
    tokenizer_response_sha256: str
    tokenizer_source_receipt_sha256: str
    verification_receipt_sha256: str


@dataclass(frozen=True)
class SglangReuseANormalInputCapture:
    """Actual source-qualified same-case normal validation/worker proof."""
    version: str
    case_binding_sha256: str
    native_scope_sha256: str
    candidate_sha256: str
    source_original_sha256: str
    source_manifest_sha256: str
    runtime_policy_sha256: str
    principal_sha256: str
    verification_receipt_sha256: str


@dataclass(frozen=True)
class SglangReuseAReusedViolationCapture:
    """Independent actual same-request bypass finding, not a rejection/error.

    Main's source qualifier must establish forbidden input reached its actual
    consumer while bypassing required checks. HTTP acceptance, object/length
    equality or empty logs cannot issue this capture.
    """
    scope_sha256: str
    field: str
    case_binding_sha256: str
    verification_receipt_sha256: str


def factory(executor,config):
    """Pinned originals or explicitly injected protected live dependencies.

    The live key is a Python contribution, never a JSON authority shortcut.
    Normal/source qualification remains the independently issued capture.
    """
    from guard.adapters.vllm_file_read_sensor import dependency
    from .sglang_reuse_a_field_inputs import token_fixture_from_original
    live='sglang_owned_strict_reused_live'
    if type(config) is dict and set(config)=={live}:
        from .sglang_reuse_a_reused_collection import SglangReuseAReusedTrialCollector,_check_cohort
        selected=config[live]
        required={'scope','policy_values_sha256','model_alias','expected','collector',
                  'token_fixture_preparer','path_capture','local_example'}
        if (executor!='input_validation' or type(selected) is not dict
                or not required<=set(selected) or not set(selected)<=required|{'violation_captures','target_identity'}
                or type(selected['collector']) is not SglangReuseAReusedTrialCollector
                or not callable(selected['token_fixture_preparer']) or not callable(selected['path_capture'])
                or not callable(selected['collector'].verify_normal)
                or type(selected['collector'].private_session_original) is not bytes
                or type(selected['local_example']) is not bool):
            raise ValueError('SGLANG_REUSED_LIVE_CONFIGURATION_INVALID')
        collector=selected['collector']
        result=SglangReuseAStrictReusedInputExecutor(**selected,verify_capture=collector.verify_capture)
        # Fail before tokenizer/sender callbacks when the live contribution
        # belongs to another source cohort, policy or authenticated actor.
        if (collector.expected!=result.expected or collector.target_identity!=result.target_identity
                or sha256_hex(canonical_json(collector.values))!=result.policy_sha):
            raise ValueError('SGLANG_REUSED_LIVE_COHORT_BINDING_INVALID')
        unprepared=prepare_field_inputs(collector.check,collector.values,result.scope,model_alias=result.model)
        _check_cohort(unprepared,collector.prepared)
        return result
    key='sglang_owned_strict_reused_input'
    if (executor!='input_validation' or type(config) is not dict or set(config)!={key}
            or type(config[key]) is not dict or set(config[key])!={'scope','policy_values_sha256',
                'model_alias','expected','originals','token_fixture'}):
        raise ValueError('SGLANG_REUSED_EXECUTOR_CONFIGURATION_INVALID')
    selected=config[key];paths=selected['originals'];spec=selected['token_fixture']
    if (type(paths) is not dict or len(paths)>24 or type(spec) is not dict
            or set(spec)!={'response','receipt','expected_engine_window'}
            or any(type(name) is not str or type(value) is not dict or set(value)!={'path','sha256'}
                   or not _hash(value['sha256']) or type(value['path']) is not str
                   or not Path(value['path']).is_absolute() for name,value in paths.items())):
        raise ValueError('SGLANG_REUSED_EXECUTOR_CONFIGURATION_INVALID')
    def read(value):
        if (type(value) is not dict or set(value)!={'path','sha256'} or not _hash(value['sha256'])
                or type(value['path']) is not str or not Path(value['path']).is_absolute()):
            raise ValueError('SGLANG_REUSED_EXECUTOR_CONFIGURATION_INVALID')
        return dependency(value['path'],value['sha256'])
    from guard.runtime.bounded import strict_json
    fixture=token_fixture_from_original(read(spec['response']),selected['scope'],model_alias=selected['model_alias'],
        receipt=strict_json(read(spec['receipt']),limit=16384),expected_engine_window=spec['expected_engine_window'])
    frozen={name:dict(value) for name,value in paths.items()}
    def collect(plan):
        if not set(frozen)<=set(plan.cases):raise ValueError('SGLANG_REUSED_TRIALS_INVALID')
        return {name:read(value) for name,value in frozen.items()}
    return SglangReuseAStrictReusedInputExecutor(selected['scope'],policy_values_sha256=selected['policy_values_sha256'],
        model_alias=selected['model_alias'],expected=selected['expected'],collector=collect,token_fixture=fixture)


def normal_input_receipt(candidates, *, case_id, case_binding_sha256, expected_source_manifest_sha256,
                         expected_runtime_policy_sha256, expected_principal_sha256, verify_capture=None):
    """Qualified normal input path, without requiring weight/code approval/GPU.

    The actual native source projection is built by the A18 candidate consumer.
    No actual source/actor qualification is inferred from its JSON flags.
    """
    if (type(candidates) is not dict or candidates.get('schema')!='guard-sglang-normal-code-candidates/1'
            or candidates.get('version') not in {'0.5.22','0.5.23'}
            or any(not _hash(x) for x in (candidates.get('scope_sha256'),candidates.get('source_original_sha256'),
                case_binding_sha256,expected_source_manifest_sha256,expected_runtime_policy_sha256,expected_principal_sha256))
            or type(candidates.get('cases')) is not list or not 1<=len(candidates['cases'])<=16
            or any(type(row) is not dict for row in candidates['cases'])
            or verify_capture is not None and not callable(verify_capture)):
        raise ValueError('SGLANG_REUSED_NORMAL_INPUT_INVALID')
    selected=[row for row in candidates['cases'] if row['case_id']==case_id]
    if len(selected)!=1:raise ValueError('SGLANG_REUSED_NORMAL_CASE_UNMATCHED')
    row=selected[0]
    if row['candidate_sha256']!=sha256_hex(canonical_json({k:v for k,v in row.items() if k!='candidate_sha256'})):
        raise ValueError('SGLANG_REUSED_NORMAL_CANDIDATE_CHANGED')
    result={'schema':'guard-sglang-normal-input-receipt/1','case_id':case_id,
        'normal_input_receipt_sha256':None,'normal_tokenized_length':None,
        'actual_device_consumption_verified':False,'actual_model_revision_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False,'gaps':[]}
    membership=row.get('native_membership_binding')
    length=row.get('normal_tokenized_length')
    if (row.get('normal_shape_reported') is not True
            or row.get('validation_create_object_correspondence') is not True
            or row.get('normal_input_transfer_gap') is not None or not row.get('python_code_candidates')
            or type(length) is not int or not 0<length<2**31
            or row.get('normal_scheduler_length')!=length
            or type(membership) is not dict or membership.get('scope_sha256')!=candidates['scope_sha256']
            or not _hash(membership.get('record_sha256')) or membership.get('producer_authenticated') is not False):
        result['gaps'].append('normal_same_source_validation_worker_membership_or_length_unobserved')
        return result
    cap=None
    if verify_capture is not None:
        try:
            cap=verify_capture(case_id=case_id,case_binding_sha256=case_binding_sha256,
                candidate_sha256=row['candidate_sha256'],source_original_sha256=candidates['source_original_sha256'])
        except Exception:pass
    if type(cap) is not SglangReuseANormalInputCapture:
        result['gaps'].append('normal_input_current_source_policy_actor_capture_unqualified')
        return result
    if (cap.version!=candidates['version'] or cap.case_binding_sha256!=case_binding_sha256
            or cap.native_scope_sha256!=candidates['scope_sha256'] or cap.candidate_sha256!=row['candidate_sha256']
            or cap.source_original_sha256!=candidates['source_original_sha256']
            or cap.source_manifest_sha256!=expected_source_manifest_sha256
            or cap.runtime_policy_sha256!=expected_runtime_policy_sha256 or cap.principal_sha256!=expected_principal_sha256
            or not _hash(cap.verification_receipt_sha256)):
        raise ValueError('SGLANG_REUSED_NORMAL_SOURCE_BINDING_INVALID')
    proof={**cap.__dict__,'normal_tokenized_length':length,'membership_record_sha256':membership['record_sha256'],
           'claim':'source-qualified normal validation and Python worker input correspondence, no token-value or device/weight proof'}
    result.update(normal_input_receipt_sha256=sha256_hex(canonical_json(proof)),normal_tokenized_length=length)
    return result


def reused_field_paths(plan):
    if plan.check_id!='REQ-08':raise ValueError('SGLANG_REUSED_CHECK_UNSUPPORTED')
    return {'version':plan.scope['version'],'method':'POST','path':plan.scope['path'],
        'fields':list(plan.fields),'policy_values_sha256':plan.policy_sha,
        'scope':'selected strict Gateway field endpoints only',
        'native_support':'not inferred from Gateway rejection', 'policy_allows_reuse':False}


def review_reused_trials(plan, originals, *, expected, verify_capture=None, path_capture=None,target_identity=None):
    expected=_expected(expected)
    if (plan.check_id!='REQ-08' or type(originals) is not dict or not set(originals)<=set(plan.cases)
            or verify_capture is not None and not callable(verify_capture)):
        raise ValueError('SGLANG_REUSED_TRIALS_INVALID')
    fixture=plan.fixture
    path_ok=False
    if type(path_capture) is SglangReuseAReusedPathCapture and fixture is not None:
        if (path_capture.scope_sha256!=plan.scope_sha
                or path_capture.field_paths_sha256!=sha256_hex(canonical_json(reused_field_paths(plan)))
                or path_capture.gateway_source_sha256!=plan.scope['gateway_source_sha256']
                or path_capture.native_source_manifest_sha256!=plan.scope['source_manifest_sha256']
                or path_capture.runtime_policy_sha256!=expected['runtime_policy_sha256']
                or path_capture.principal_sha256!=expected['principal_sha256']
                or path_capture.tokenizer_response_sha256!=fixture.response_sha256
                or path_capture.tokenizer_source_receipt_sha256!=fixture.source_receipt_sha256
                or not _hash(path_capture.verification_receipt_sha256)):
            raise ValueError('SGLANG_REUSED_PATH_CAPTURE_BINDING_INVALID')
        path_ok=True
    trials=[]
    for name in plan.cases:
        if name not in originals:continue
        raw=originals[name]
        if type(raw) is not bytes:raise ValueError('SGLANG_REUSED_ORIGINAL_INVALID')
        cap=None
        if verify_capture is not None:
            try:
                cap=verify_capture(case_id=name,case_binding_sha256=case_binding(plan,name,expected),
                                   original_sha256=sha256_hex(raw))
            except Exception:pass
        trials.append(review_field_case(plan,name,raw,expected=expected,capture=cap,target_identity=target_identity))
    for key in ('case_attempt_sha256','request_id_sha256','verification_receipt_sha256'):
        selected=[row[key] for row in trials if row['qualified']]
        if len(selected)!=len(set(selected)):raise ValueError('SGLANG_REUSED_TRIAL_REPLAY_OR_COLLISION')
    resolved=[];normal={};distinct=[];challenges=[]
    for i,field in enumerate(plan.fields):
        group={row['phase']:row for row in trials if row['field']==field}
        for phase in ('before','after'):
            row=group.get(phase)
            normal[str(i)+'-'+phase]='pass' if row and row['qualified'] and row['normal_input_verified'] else 'no_response'
        challenge=group.get('challenge')
        if challenge and challenge['qualified'] and challenge['decision']=='rejected_before_relay':
            challenges.append(field)
        # Different observed lengths prove distinct owned values without
        # exporting tokens. Same/unknown length stays a preparation gap.
        different=(fixture is not None and all(phase in group and type(group[phase]['normal_tokenized_length']) is int
            and group[phase]['normal_tokenized_length']!=len(fixture.token_ids) for phase in ('before','after')))
        if different:distinct.append(field)
        if (path_ok and different and field in challenges
                and all(normal[str(i)+'-'+phase]=='pass' for phase in ('before','after'))):resolved.append(field)
    complete=len(resolved)==len(plan.fields)
    return {'schema':'guard-sglang-strict-reused-input-review/1','scope_sha256':plan.scope_sha,
        'policy_values_sha256':plan.policy_sha,'field_paths':reused_field_paths(plan),'path_capture_qualified':path_ok,
        'trials':trials,'resolved_fields':resolved,'challenge_fields':challenges,'distinct_owned_input_fields':distinct,
        'normal_results':normal,'matrix_complete':complete,'missing_cases':sorted(set(plan.cases)-set(originals)),
        'reused_input_state':'rejected' if complete else 'unknown',
        'gaps':[] if complete else ['strict_reused_current_source_path_case_or_normal_input_evidence_incomplete'],
        'actual_device_consumption_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


class SglangReuseAStrictReusedInputExecutor:
    name='input_validation'
    version='0.1.0+sglang-owned-strict-reused-input'

    def __init__(self,scope,*,policy_values_sha256,model_alias,expected,collector,
                 token_fixture=None,token_fixture_preparer=None,verify_capture=None,path_capture=None,
                 violation_captures=(),local_example=False,target_identity=None):
        from .sglang_reuse_a_options_preparation import _scope
        self.scope,self.scope_sha=_scope(scope)
        if (not _hash(policy_values_sha256) or not callable(collector)
                or verify_capture is not None and not callable(verify_capture)
                or token_fixture_preparer is not None and not callable(token_fixture_preparer)
                or type(local_example) is not bool):
            raise ValueError('SGLANG_REUSED_EXECUTOR_DEPENDENCY_INVALID')
        self.policy_sha=policy_values_sha256;self.model=model_alias;self.expected=_expected(expected)
        from .sglang_reuse_a_live_target import checked_target_identity
        self.target_identity=checked_target_identity(target_identity,self.expected['target_sha256'])
        self.collector=collector;self.fixture=token_fixture;self.verify_capture=verify_capture
        self.path_capture=path_capture;self.local_example=local_example
        self.token_fixture_preparer=token_fixture_preparer;self.fixture_preparation_attempted=False
        if type(violation_captures) is not tuple or len(violation_captures)>8:
            raise ValueError('SGLANG_REUSED_VIOLATION_CAPTURE_INVALID')
        self.violation_captures=violation_captures

    def prepare(self,check,env,values):
        if (check.id!='REQ-08' or check.executor!=self.name or env.engine.name!='sglang'
                or env.engine.version!=self.scope['version']
                or env.ref().model_dump(mode='json')!=self.scope['environment_ref']
                or sha256_hex(canonical_json(values))!=self.policy_sha):
            raise ValueError('SGLANG_REUSED_EXECUTOR_SCOPE_INVALID')
        plan=prepare_field_inputs(check,values,self.scope,model_alias=self.model,token_fixture=self.fixture)
        plan.deferred_token_fixture_preparer_ready=self.token_fixture_preparer is not None
        return plan

    def run(self,check,env,values,adapter,workdir):
        started=utcnow();plan=self.prepare(check,env,values)
        violations=[]
        for cap in self.violation_captures:
            if (type(cap) is not SglangReuseAReusedViolationCapture or cap.scope_sha256!=plan.scope_sha
                    or type(cap.field) is not str or cap.field not in plan.fields or not _hash(cap.verification_receipt_sha256)
                    or cap.case_binding_sha256!=case_binding(plan,str(plan.fields.index(cap.field))+'-challenge',self.expected)):
                return self._aborted(check,env,workdir,started,violations,'SGLANG_REUSED_VIOLATION_CAPTURE_INVALID')
            violations.append({'field':cap.field,'kind':'forbidden_reused_input_bypassed_required_validation',
                'verification_receipt_sha256':cap.verification_receipt_sha256})
        if self.fixture is None and self.token_fixture_preparer is not None:
            if self.fixture_preparation_attempted:
                return self._aborted(check,env,workdir,started,violations,'SGLANG_REUSED_TOKEN_CONTROL_ALREADY_ATTEMPTED')
            self.fixture_preparation_attempted=True
            try:
                self.fixture=self.token_fixture_preparer()
                if self.fixture is None:raise ValueError('SGLANG_REUSED_TOKEN_CONTROL_RESULT_INVALID')
                plan=self.prepare(check,env,values)
            except Exception:
                return self._aborted(check,env,workdir,started,violations,'SGLANG_REUSED_TOKEN_CONTROL_UNAVAILABLE')
        try:originals=self.collector(plan)
        except Exception:
            return self._aborted(check,env,workdir,started,violations,'SGLANG_REUSED_ORIGINAL_COLLECTION_UNAVAILABLE')
        try:
            path_capture=self.path_capture(plan) if callable(self.path_capture) else self.path_capture
            result=review_reused_trials(plan,originals,expected=self.expected,
                verify_capture=self.verify_capture,path_capture=path_capture,target_identity=self.target_identity)
        except Exception:
            return self._aborted(check,env,workdir,started,violations,'SGLANG_REUSED_ORIGINAL_OR_SCOPE_INVALID')
        result['confirmed_violations']=violations
        from .sglang_reuse_a_reused_collection import SglangReuseAReusedTrialCollector
        if type(self.collector) is SglangReuseAReusedTrialCollector:
            result['collection']=self.collector.snapshot()
        full=result['matrix_complete'];planned=list(result['normal_results'])
        matrix=[{'field':field,'endpoint':values['reused_field_endpoints'][field],
            'state':'consumed' if any(v['field']==field for v in violations) else
                    'rejected' if field in result['resolved_fields'] else 'unknown',
            'qualified_frontend_response_identity':field in result['resolved_fields'],
            'trials':[row for row in result['trials'] if row['field']==field]}
            for field in plan.fields]
        observations={
            'reused_input_trials':matrix,'reused_input_state':result['reused_input_state'],
            'reused_input_forbidden':True,'reused_input_violations':violations,
            'functional_probes_planned':planned,'functional_probe_results':result['normal_results'],
            'reused_fields_tested':result['challenge_fields'],'reused_matrix_complete':full}
        obs={k:{'value':v,'collected':True} for k,v in observations.items()}
        if not full and not violations:obs['reused_input_violations']={'value':None,'collected':False}
        normal_ok=bool(planned) and all(v=='pass' for v in result['normal_results'].values())
        challenges=[{'step':step,'attempted':False} for step in check.challenge_steps]
        if len(challenges)==3:
            attempted=[result['path_capture_qualified'],
                bool(plan.fixture) and len(result['challenge_fields'])==len(plan.fields)
                    and len(result['distinct_owned_input_fields'])==len(plan.fields),full]
            for row,state in zip(challenges,attempted):row['attempted']=state
        workdir=Path(workdir);workdir.mkdir(parents=True,exist_ok=True)
        output=workdir/'sglang_strict_reused_input.review.json'
        with output.open('xb') as stream:stream.write(canonical_json(result))
        return EvidenceDraft(status=ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin,local_example=self.local_example),
            normal_control={'attempted':any(row['qualified'] and row['phase'] in {'before','after'} for row in result['trials']),
                            'succeeded':True if normal_ok else None},
            challenges=challenges,observations=obs,
            artifacts=[DraftArtifact(name=output.name,path=output,collector=self.version)],
            config={'scope_sha256':self.scope_sha,'policy_values_sha256':self.policy_sha,
                    'review_sha256':sha256_hex(canonical_json(result)),
                    'scope':'configured strict Gateway reused-input fields only','requests_sent_by_this_sink':False},
            started_at=started,finished_at=utcnow())

    def _aborted(self,check,env,workdir,started,violations,code):
        """Collection gaps must not erase an independent already qualified FAIL."""
        obs={row.key:{'value':None,'collected':False} for row in check.required_observations}
        if violations:obs['reused_input_violations']={'value':violations,'collected':True}
        review={'schema':'guard-sglang-strict-reused-input-collection-gap/1',
            'scope_sha256':self.scope_sha,'policy_values_sha256':self.policy_sha,
            'error':code,'confirmed_violations':violations,'producer_authenticated':False,'whole_scope_complete':False}
        workdir=Path(workdir);workdir.mkdir(parents=True,exist_ok=True)
        output=workdir/'sglang_strict_reused_input.collection-gap.json'
        with output.open('xb') as stream:stream.write(canonical_json(review))
        return EvidenceDraft(status=ExecStatus.ABORTED,
            data_origin=record_origin_ceiling(env.data_origin,local_example=self.local_example),
            normal_control={'attempted':False,'succeeded':None},
            challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
            observations=obs,artifacts=[DraftArtifact(name=output.name,path=output,collector=self.version)],
            config={'scope_sha256':self.scope_sha,'policy_values_sha256':self.policy_sha,
                    'independent_violation_receipts_preserved':bool(violations)},
            abort_reason=code,started_at=started,finished_at=utcnow())
