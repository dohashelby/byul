"""Explicit SGLang host-only two-phase sampling execution and consumption.

Each phase retains the original sixteen native-slot bound and original source
qualified collector. Trusted Main callbacks activate/seal the actual selected
installation; JSON, a prepared asset list or a RETURN cannot issue that lease.
No sender, engine import, Runtime edit or global provider registration exists.
"""
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
import threading
from guard.models import canonical_json,sha256_hex,utcnow,ExecStatus,DataOrigin,ORIGIN_STRENGTH
from guard.executors.base import EvidenceDraft,DraftArtifact,record_origin_ceiling
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_field_review import _expected
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_recording_context import _integer

_PHASE_ERROR_CODES=frozenset('SGLANG_SAMPLING_PHASE_'+name for name in (
    'PLAN_INVALID','BINDING_UNMATCHED','SOURCE_POLICY_UNMATCHED','MODEL_UNMATCHED',
    'ACTIVATION_UNQUALIFIED','SEAL_UNQUALIFIED','NATIVE_SEAL_UNQUALIFIED',
    'UNEXECUTED_NATIVE_CLAIM_INVALID','CALLBACK_REQUIRED','ALREADY_ATTEMPTED',
    'EXECUTOR_SCOPE_INVALID','LIVE_EXECUTOR_REQUIRED','COHORT_UNMATCHED',
    'OVERLAP_UNQUALIFIED','ORIGINAL_MISSING'))


def _match_phases(core,exposed,expected):
    from .sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan
    if type(core) is not SglangReuseASamplingPlan or type(exposed) is not SglangReuseASamplingPlan:
        raise ValueError('SGLANG_SAMPLING_PHASE_PLAN_INVALID')
    expected=_expected(expected)
    stable=lambda scope:{k:v for k,v in scope.items() if k not in {'attempt_id','window_ns'}}
    if (stable(core.scope)!=stable(exposed.scope) or core.scope['attempt_id']==exposed.scope['attempt_id']
            or core.values!=exposed.values or core.policy_sha!=exposed.policy_sha
            or core.count_combination_profile is None or exposed.count_combination_profile is not None
            or getattr(core,'exposed_field_profile',None) is not None
            or getattr(exposed,'exposed_field_profile',None) is None):
        raise ValueError('SGLANG_SAMPLING_PHASE_BINDING_UNMATCHED')
    stable_probe=lambda p:{k:v for k,v in p.items() if k not in {'scope_sha256','probe_sha256','options'}}
    if (stable_probe(core.probe)!=stable_probe(exposed.probe)
            or core.probe['runtime_policy_sha256']!=expected['runtime_policy_sha256']
            or any(exposed.probe['options'].get(k)!=v for k,v in core.probe['options'].items())
            or set(exposed.probe['options'])-set(core.probe['options'])!={'seed','stop'}):
        raise ValueError('SGLANG_SAMPLING_PHASE_SOURCE_POLICY_UNMATCHED')
    if len({core.body(n)['model'] for n in core.cases}|{exposed.body(n)['model'] for n in exposed.cases})!=1:
        raise ValueError('SGLANG_SAMPLING_PHASE_MODEL_UNMATCHED')


def review_sampling_phase_pair(core,core_review,exposed,exposed_review,*,expected):
    """Join already protected per-case phase reviews, never grant authority.

    Original core conditions are all retained. Only its uncovered seed/stop
    condition is discharged by the independent full exposed-phase condition
    set; any other actual exposed field remains an implementation gap.
    """
    from .sglang_reuse_a_sampling_conditions import review_sampling_required_conditions
    from .sglang_reuse_a_sampling_exposure_conditions import review_sampling_exposed_conditions
    _match_phases(core,exposed,expected)
    left=review_sampling_required_conditions(core,core_review,expected=expected)
    right=review_sampling_exposed_conditions(exposed,exposed_review,expected=expected)
    conditions={'core/'+k:deepcopy(v) for k,v in left['conditions'].items()}
    conditions.update({'exposed/'+k:deepcopy(v) for k,v in right['conditions'].items()})
    extras=set(core.probe['exposed_extra_fields'])-set(core.values['allowed_sampling_options'])-{'response_format','tools','tool_choice'}
    covered=extras=={'seed','stop'} and right['all_exposed_phase_conditions_satisfied'] is True
    conditions['core/all_actual_exposed_sampling_fields_covered']=dict(
        state='satisfied' if covered else 'unobserved',
        missing=[] if covered else ['all actual extra fields must have the corresponding complete same-context phase'])
    core_worker=left.get('worker_context_sha256');seed_worker=right.get('seed_worker_context_sha256')
    same_worker=bool(_hash(core_worker) and _hash(seed_worker) and core_worker==seed_worker)
    conditions['core/same_worker_option_and_seed_consumption']=dict(
        state='satisfied' if same_worker else 'unobserved',
        missing=[] if same_worker else
            ['one identical actual worker context for the core option and exposed seed consumption originals'])
    violations=[dict(phase=phase,**v) for phase,part in (('core',left),('exposed',right))
        for v in part['verified_boundary_violations']]
    complete=all(v['state']=='satisfied' for v in conditions.values())
    return dict(schema='guard-sglang-sampling-two-phase-consumption/1',
        core_scope_sha256=core.scope_sha,exposed_scope_sha256=exposed.scope_sha,
        core_review_sha256=sha256_hex(canonical_json(core_review)),
        exposed_review_sha256=sha256_hex(canonical_json(exposed_review)),
        worker_context_sha256=core_worker if same_worker else None,
        conditions=conditions,verified_boundary_violations=violations,
        all_required_conditions_satisfied=complete,
        runner_consumption_verified_value=False if violations else True if complete else None,
        runner_consumption_verified_collected=bool(violations) or complete,
        known_gateway_policy_boundary_failure=bool(right['verified_boundary_violations']),
        whole_check_verified=False,device_completion_verified=False,producer_authenticated=False)


@dataclass(frozen=True)
class SglangReuseASamplingPhaseLease:
    """Trusted Main live callback result, not a serializable permit loader.

    Main must validate actual installed source/target activation and the clock
    before constructing this value. Hash/consistency alone does not do so.
    """
    phase:str
    scope_sha256:str
    sampling_receipt_sha256:str
    activated_ns:int
    activation_receipt_sha256:str
    clock_receipt_sha256:str
    verification_receipt_sha256:str


@dataclass(frozen=True)
class SglangReuseASamplingPhaseSeal:
    phase:str
    lease_sha256:str
    sealed_ns:int
    native_original_pair_sha256:str|None
    verification_receipt_sha256:str


def _lease(value,phase,plan,collector):
    if (type(value) is not SglangReuseASamplingPhaseLease or value.phase!=phase
            or value.scope_sha256!=plan.scope_sha
            or any(not _hash(getattr(value,k)) for k in ('scope_sha256','sampling_receipt_sha256',
                'activation_receipt_sha256','clock_receipt_sha256','verification_receipt_sha256'))
            or value.sampling_receipt_sha256!=sha256_hex(canonical_json(collector.sampling_receipt))
            or not _integer(value.activated_ns)
            or not plan.scope['window_ns']['start_ns']<=value.activated_ns<=plan.scope['window_ns']['end_ns']):
        raise ValueError('SGLANG_SAMPLING_PHASE_ACTIVATION_UNQUALIFIED')


def _seal(value,phase,lease,plan,review,*,collection_attempted=True):
    native=review.get('native');pair=native.get('original_pair') if type(native) is dict else None
    if (type(collection_attempted) is not bool or type(lease) is not SglangReuseASamplingPhaseLease
            or type(value) is not SglangReuseASamplingPhaseSeal or value.phase!=phase
            or value.lease_sha256!=sha256_hex(canonical_json(vars(lease)))
            or not _hash(value.verification_receipt_sha256)
            or not _integer(value.sealed_ns)
            or not lease.activated_ns<=value.sealed_ns<=plan.scope['window_ns']['end_ns']):
        raise ValueError('SGLANG_SAMPLING_PHASE_SEAL_UNQUALIFIED')
    if collection_attempted:
        if (not _hash(value.native_original_pair_sha256) or type(pair) is not dict or not pair
                or value.native_original_pair_sha256!=sha256_hex(canonical_json(pair))):
            raise ValueError('SGLANG_SAMPLING_PHASE_NATIVE_SEAL_UNQUALIFIED')
    elif value.native_original_pair_sha256 is not None or pair is not None:
        # No actual collector call means no native evidence may be invented to
        # release a prepared activation. This proves cleanup only, never data.
        raise ValueError('SGLANG_SAMPLING_PHASE_UNEXECUTED_NATIVE_CLAIM_INVALID')


def _failure_code(exc):
    # Only our closed diagnostic identifiers may escape; never paths, bodies,
    # source values, arbitrary callback messages or credential-bearing text.
    if type(exc) is ValueError:
        args=exc.args
        if type(args) is tuple and len(args)==1 and type(args[0]) is str:
            code=args[0]
            if code in _PHASE_ERROR_CODES:
                return code
    name=type.__getattribute__(type(exc),'__name__')
    return name if type(name) is str and 0<len(name)<=64 and name.isascii() and name.isidentifier() else 'Exception'


class SglangReuseASamplingPhasedExecutor:
    """Sequential actual existing executors; abort before unsafe phase reuse.

    provide_phase(phase) returns the existing protected live trials executor.
    activate(phase,executor,plan) installs/arms the exact prepared cohort and
    returns a trusted Main lease *before* any request. seal(...,draft) seals and
    qualifies the actual originals even when the phase failed. No automatic
    retry is made. Second phase never starts before a valid first seal.
    """
    name='sampling_validation'
    version='0.1.0+sglang-owned-two-phase-sampling'
    def __init__(self,*,expected,provide_phase,activate,seal,selected_version=None):
        if not all(callable(v) for v in (provide_phase,activate,seal)):
            raise ValueError('SGLANG_SAMPLING_PHASE_CALLBACK_REQUIRED')
        if selected_version is not None and (type(selected_version) is not str or selected_version not in {'0.5.22','0.5.23'}):
            raise ValueError('SGLANG_SAMPLING_PHASE_EXECUTOR_SCOPE_INVALID')
        self.selected_version=selected_version
        self.expected=_expected(expected);self.provide=provide_phase;self.activate=activate;self.seal=seal
        self.lock=threading.Lock();self.attempted=False

    def run(self,check,env,values,adapter,workdir):
        from .sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialsExecutor,SglangReuseASamplingTrialCollector
        from guard.adapters.vllm_file_read_sensor import dependency
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_SAMPLING_PHASE_ALREADY_ATTEMPTED')
            self.attempted=True
        if (check.id!='REQ-10' or check.executor!=self.name or env.engine.name!='sglang'
                or self.selected_version is not None and env.engine.version!=self.selected_version):
            raise ValueError('SGLANG_SAMPLING_PHASE_EXECUTOR_SCOPE_INVALID')
        root=Path(workdir);root.mkdir(parents=True,exist_ok=True);started=utcnow()
        drafts=[];plans=[];reviews=[];lifecycle=[];error=None;cleanup_errors=[];previous_seal=None
        for phase in ('core','exposed'):
            lease=None;draft=None;executor=None;plan=None
            try:
                executor=self.provide(phase)
                if (type(executor) is not SglangReuseASamplingTrialsExecutor
                        or type(executor.collector) is not SglangReuseASamplingTrialCollector
                        or executor.expected!=self.expected or executor.collector.snapshot()['attempted']
                        or executor.collector.cohort is None or executor.collector.sampling_receipt is None
                        or (phase=='core')!=executor.include_count_and_combination
                        or (phase=='exposed')!=executor.exposed_field_phase):
                    raise ValueError('SGLANG_SAMPLING_PHASE_LIVE_EXECUTOR_REQUIRED')
                plan=executor.prepare(check,env,values)
                from .sglang_reuse_a_sampling_trials import prepare_strict_sampling_cohort
                from .sglang_reuse_a_sampling_preparation import validate_sampling_session
                cohort=executor.collector.cohort
                if cohort!=prepare_strict_sampling_cohort(plan,cohort['prepared'],
                        signed_body_registration=cohort.get('signed_owned_body_registration_required') is True):
                    raise ValueError('SGLANG_SAMPLING_PHASE_COHORT_UNMATCHED')
                validate_sampling_session(executor.collector.sampling_receipt,cohort['prepared'])
                if plans:_match_phases(plans[0],plan,self.expected)
                lease=self.activate(phase,executor,plan);_lease(lease,phase,plan,executor.collector)
                if previous_seal is not None and lease.activated_ns<previous_seal.sealed_ns:
                    raise ValueError('SGLANG_SAMPLING_PHASE_OVERLAP_UNQUALIFIED')
                draft=executor.run(check,env,values,adapter,root/phase);drafts.append(draft)
                specs=[a for a in draft.artifacts if a.name=='sglang_sampling_trials.review.json']
                if len(specs)!=1:raise ValueError('SGLANG_SAMPLING_PHASE_ORIGINAL_MISSING')
                review=strict_json(dependency(specs[0].path,draft.config['review_sha256']),limit=8*1024**2)
                plans.append(plan);reviews.append(review)
            except Exception as exc:
                error=_failure_code(exc)
            finally:
                if lease is not None:
                    try:
                        ended=self.seal(phase,executor,plan,lease,draft)
                        attempted=executor.collector.snapshot()['attempted']
                        _seal(ended,phase,lease,plan,reviews[-1] if len(reviews)>len(lifecycle) else {},
                            collection_attempted=attempted)
                        previous_seal=ended;lifecycle.append(dict(lease=vars(lease),seal=vars(ended),
                            collection_attempted=attempted,native_evidence_claimed=attempted))
                    except Exception:
                        cleanup_errors.append('SAMPLING_PHASE_SEAL_UNQUALIFIED')
                        error=error or 'SAMPLING_PHASE_SEAL_UNQUALIFIED'
            if error is not None or draft is None or draft.status!=ExecStatus.COMPLETED:
                error=error or 'SAMPLING_PHASE_COLLECTION_ABORTED';break
        joined=None
        if error is None:
            try:joined=review_sampling_phase_pair(plans[0],reviews[0],plans[1],reviews[1],expected=self.expected)
            except Exception:error='SAMPLING_PHASE_PAIR_UNMATCHED'
        obs={}
        if drafts:
            obs={k:v.model_dump(mode='json') for k,v in drafts[0].observations.items()}
        obs['runner_consumption_verified']=dict(value=joined['runner_consumption_verified_value'] if joined else None,
            collected=bool(joined and joined['runner_consumption_verified_collected']))
        known=bool(joined and joined['known_gateway_policy_boundary_failure'])
        obs['sglang_sampling_policy_boundary_failure']=dict(value=known if joined and (known or joined['all_required_conditions_satisfied']) else None,
            collected=bool(joined and (known or joined['all_required_conditions_satisfied'])))
        # A valid known violation in a completed earlier phase survives a later
        # collection failure; do not replace that actual observation with None.
        for draft in drafts:
            for key in ('runner_consumption_verified','sglang_sampling_policy_boundary_failure'):
                value=draft.observations.get(key)
                if value is not None and value.collected and value.value is (False if key=='runner_consumption_verified' else True):
                    obs[key]=value.model_dump(mode='json')
        report=dict(schema='guard-sglang-sampling-two-phase-execution/1',lifecycle=lifecycle,
            phase_review_sha256=[sha256_hex(canonical_json(r)) for r in reviews],joined=joined,collection_error=error,
            cleanup_errors=cleanup_errors,
            native_slot_cap_per_phase=16,automatic_retries=0,whole_check_verified=False)
        path=root/'sglang_sampling_phases.review.json'
        with path.open('xb') as stream:stream.write(canonical_json(report))
        origin=min([record_origin_ceiling(env.data_origin,local_example=False),*[d.data_origin for d in drafts]],
            key=ORIGIN_STRENGTH.__getitem__)
        if error and origin==DataOrigin.MEASURED:origin=DataOrigin.DECLARED
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED,data_origin=origin,
            normal_control=dict(attempted=bool(drafts),succeeded=True if len(drafts)==2
                and all(d.normal_control.succeeded is True for d in drafts) else None),
            challenges=[dict(step=step,attempted=len(drafts)==2 and all(
                i<len(d.challenges) and d.challenges[i].attempted for d in drafts)) for i,step in enumerate(check.challenge_steps)],
            observations=obs,artifacts=[DraftArtifact(name=('core' if i==0 else 'exposed')+'-'+a.name,
                path=a.path,collector=a.collector) for i,d in enumerate(drafts) for a in d.artifacts]+
                [DraftArtifact(name=path.name,path=path,collector=self.version)],
            config=dict(expected_context_sha256=sha256_hex(canonical_json(self.expected)),
                phase_lifecycle_sha256=sha256_hex(canonical_json(lifecycle)),review_sha256=sha256_hex(canonical_json(report)),
                native_slot_cap_per_phase=16,requests_sent_by_this_coordinator=False),
            abort_reason=error,cleanup_errors=cleanup_errors,started_at=started,finished_at=utcnow())


def factory(executor,config,*,version):
    """Explicit trusted callback configuration, no JSON callback discovery.

    Main's SGLang-only provider may whitelist this implementation. It must
    supply actual protected phase installers/sealers and current collectors;
    this selector itself installs nothing and grants no source/field authority.
    """
    key='sglang_owned_sampling_phases'
    if (executor!='sampling_validation' or type(version) is not str or version not in {'0.5.22','0.5.23'}
            or type(config) is not dict or set(config)!={key} or type(config[key]) is not dict
            or set(config[key])!={'expected','provide_phase','activate','seal'}):
        raise ValueError('SGLANG_SAMPLING_PHASE_FACTORY_CONFIGURATION_INVALID')
    return SglangReuseASamplingPhasedExecutor(**config[key],selected_version=version)
