"""SGLang-only cohort consumer using the existing upstream EvidenceDraft interface."""
from collections import defaultdict
import re
from guard.models import canonical_json, sha256_hex
from .sglang_reuse_a_recording_context import _context

def _source_reference(record, **positions):
    """Reference already collected wire rows; a reference is not admission."""
    context = record['summary']['context']
    if (record['summary'].get('recording_closed') is not True
            or not _context(context) or record.get('name') != f"pid-{context['pid']}-{context['start_ticks']}.jsonl"
            or type(record.get('sha256')) is not str or re.fullmatch('[0-9a-f]{64}',record['sha256']) is None
            or type(record.get('bytes')) is not int or not 0 < record['bytes'] <= 2*1024**2
            or set(positions) not in ({'seq'},{'call_seq','return_seq'})
            or any(type(v) is not int or not 0 <= v < 2**63 for v in positions.values())
            or 'call_seq' in positions and positions['call_seq'] >= positions['return_seq']):
        return None
    return {'recording_name':record['name'],'recording_sha256':record['sha256'],
        'recording_bytes':record['bytes'],**positions}

def sglang_reuse_a_budget_analysis(records,scope,*,admission=None):
    """Consume sealed cohort counters, preserving absent costs and enforcement.

    Aggregate values are the latest observed scalar samples in this source
    window, not final request costs or proof that a budget was enforced. A
    sealed admission packet adds current membership/effective-limit and
    fairness/boundary evaluation metadata; it never completes the scope.
    """
    from guard.models import Ref
    from .sglang_reuse_a_scheduler_sensor import sglang_reuse_a_budget_scope, BUDGET_POINTS
    from .sglang_reuse_a_scheduler_recording import sglang_reuse_a_parse_budget_observation
    scope=sglang_reuse_a_budget_scope(scope);scope_sha=sha256_hex(canonical_json(scope))
    for key,kind in (('plan_ref','PLAN'),('policy_ref','POL'),('environment_ref','ENV')):
        if Ref.model_validate(scope[key]).kind!=kind:raise ValueError('SGLANG_BUDGET_REFERENCE_INVALID')
    if records is not None and (type(records) is not list or len(records)>16):
        raise ValueError('SGLANG_BUDGET_RECORD_SET_INVALID')
    result={'schema':'guard-sglang-cohort-budget-analysis/1','scope_sha256':scope_sha,
        'records_supplied':records is not None,'source_observation_count':0,'series':[],
        'observed_members':[],'unobserved_members':list(scope['expected_members']),
        'latest_observed_member_metric_sums':{},'limit_exceedance_candidates':[],
        'actual_enforcement_decisions':None,'actual_cumulative_cpu_cost_ns':None,'actual_cumulative_gpu_cost_ns':None,
        'fairness_comparison':None,'membership_receipts_independently_verified':False,
        'effective_limits_independently_verified':False,'admission':None,
        'boundary_scenario_evaluation':None,
        'activation_steps':[],'activation_violations':[],'activation_violation_candidates':[],'activation_missing':[],
        'activation_scope_complete':False,'producer_authenticated':False,'whole_scope_complete':False}
    missing=set();observed=set();latest={};counter_contexts=defaultdict(set)
    if not records:missing.add('budget_source_original_uncollected')
    for record in records or []:
        summary=record.get('summary') if type(record) is dict else None
        if (type(summary) is not dict or summary.get('recording_closed') is not True
                or summary.get('physical_process_binding_verified') is not True or not _context(summary.get('context'))):
            missing.add('budget_closed_current_process_binding_unverified');continue
        original_gaps=summary.get('gaps',[])
        if (type(original_gaps) is not list or len(original_gaps)>2048
                or any(type(gap) is not str or not 0<len(gap)<=256 for gap in original_gaps)):
            raise ValueError('SGLANG_BUDGET_ORIGINAL_GAPS_INVALID')
        if original_gaps:
            missing.add('budget_original_recording_has_gaps')
        context=summary['context']
        clock={k:context[k] for k in ('boot_sha256','time_namespace','time_offsets_sha256')}
        if sha256_hex(canonical_json(clock))!=scope['clock_domain_sha256']:
            missing.add('budget_clock_domain_unverified');continue
        pairs=summary.get('budget_observations')
        if pairs is None:missing.add('budget_source_original_uncollected');continue
        if type(pairs) is not list or len(pairs)>2048:raise ValueError('SGLANG_BUDGET_PAIR_BOUND')
        for pair in pairs:
            if type(pair) is not dict or pair.get('source_pair_verified') is not True:
                missing.add('budget_native_source_pair_unverified');continue
            reference=_source_reference(record,call_seq=pair.get('call_seq'),return_seq=pair.get('return_seq'))
            if reference is None:missing.add('budget_source_reference_unverified');continue
            if set(pair)!={'before','after','call_seq','return_seq','started_ns','finished_ns','source_pair_verified'}:
                raise ValueError('SGLANG_BUDGET_PAIR_INVALID')
            if (type(pair['started_ns']) is not int or type(pair['finished_ns']) is not int
                    or not 0<=pair['started_ns']<=pair['finished_ns']<2**63):
                raise ValueError('SGLANG_BUDGET_PAIR_CLOCK_INVALID')
            before=sglang_reuse_a_parse_budget_observation(pair['before'],expected_scope_sha256=scope_sha,context=context)
            after=sglang_reuse_a_parse_budget_observation(pair['after'],expected_scope_sha256=scope_sha,context=context)
            if not (before['phase']=='CALL' and after['phase'] in {'RETURN','RAISE'}):
                raise ValueError('SGLANG_BUDGET_PAIR_PHASE_INVALID')
            if any(before[k]!=after[k] for k in ('scope_sha256','point','context','operation','engine_operation')):
                raise ValueError('SGLANG_BUDGET_PAIR_IDENTITY_INVALID')
            for index,raw in enumerate((pair['before'],pair['after'])):
                row=sglang_reuse_a_parse_budget_observation(raw,expected_scope_sha256=scope_sha,
                    context=context,source_refs=reference)
                stamp=row['monotonic_ns']
                if (not scope['window_ns']['start_ns']<=stamp<=scope['window_ns']['end_ns']
                        or index==0 and stamp>pair['started_ns']
                        or index==1 and not pair['started_ns']<=stamp<=pair['finished_ns']):
                    raise ValueError('SGLANG_BUDGET_SOURCE_WINDOW_INVALID')
                if row['source_verified'] is not True:
                    missing.add('budget_native_source_unverified');continue
                engine_reference=None
                if row['engine_operation'] is not None:
                    engine=[p for p in summary.get('scheduler_flow',[]) if p.get('operation')==row['engine_operation']
                        and p.get('point')==row['point'] and p.get('source_pair_verified') is True]
                    if len(engine)!=1:missing.add('budget_original_engine_operation_unbound');continue
                    engine_reference=_source_reference(record,call_seq=engine[0].get('call_seq'),return_seq=engine[0].get('return_seq'))
                    if engine_reference is None:missing.add('budget_original_engine_reference_unverified');continue
                    expected={q['native_request_hmac_sha256'] for q in engine[0].get('requests',[])}
                    if not all(q['native_request_hmac_sha256'] in expected for q in row['requests']):
                        missing.add('budget_original_engine_request_unbound');continue
                elif row['point'] not in BUDGET_POINTS:
                    missing.add('budget_original_engine_operation_unprovided');continue
                if len(result['series'])>=256:
                    missing.add('budget_analysis_observation_bound');continue
                missing.update(row['gaps'])
                if row['phase']=='RAISE':missing.add('budget_original_call_raised')
                step={**row,'engine_source_reference':engine_reference}
                result['series'].append(step);result['source_observation_count']+=1
                if row['incoming_request_aborted'] is not None:
                    if result['actual_enforcement_decisions'] is None:result['actual_enforcement_decisions']=[]
                    result['actual_enforcement_decisions'].append({'kind':'native_queue_incoming_aborted_return',
                        'incoming_aborted':row['incoming_request_aborted'],
                        'runtime_limit_state':row['native_queue_limit_state'],
                        'runtime_limit_requests':row['native_queue_limit_requests'],
                        'member':row['requests'][0]['external_request_hmac_sha256'],
                        'source_reference':reference,'policy_enforcement_verified':False})
                if not row['selected_scan_complete']:missing.add('budget_selected_scope_incomplete')
                for member in row['requests']:
                    external=member['external_request_hmac_sha256']
                    if external not in scope['expected_members']:
                        raise ValueError('SGLANG_BUDGET_COHORT_MEMBER_INVALID')
                    observed.add(external)
                    if member['attempt_hmac_sha256'] is None:missing.add('budget_attempt_identity_unprovided')
                    for metric in ('prompt_tokens','output_tokens','kv_allocated_tokens','native_forward_return_count'):
                        value=member[metric]
                        if value is None:continue
                        key=(external,metric)
                        if key not in latest or latest[key]['monotonic_ns']<stamp:
                            latest[key]={'value':value,'monotonic_ns':stamp,'source_reference':reference,
                                'native_request_hmac_sha256':member['native_request_hmac_sha256'],'context':dict(context)}
                        if metric=='native_forward_return_count':counter_contexts[external].add(tuple(sorted(context.items())))
                        limit_key={'prompt_tokens':'max_prompt_tokens','output_tokens':'max_output_tokens',
                            'kv_allocated_tokens':'max_kv_tokens','native_forward_return_count':'max_native_forward_returns'}[metric]
                        limit=scope['limits'][limit_key]
                        if limit is not None and value>limit:
                            result['limit_exceedance_candidates'].append({'metric':metric,'value':value,'limit':limit,
                                'member':external,'source_reference':reference,'effective_limit_independently_verified':False})
    result['observed_members']=sorted(observed);result['unobserved_members']=sorted(set(scope['expected_members'])-observed)
    if result['unobserved_members']:missing.add('budget_cohort_members_unobserved')
    for metric in ('prompt_tokens','output_tokens','kv_allocated_tokens','native_forward_return_count'):
        values=[latest.get((member,metric)) for member in scope['expected_members']]
        complete=all(v is not None for v in values)
        if metric=='native_forward_return_count' and any(len(v)>1 for v in counter_contexts.values()):
            complete=False;missing.add('budget_forward_counter_process_scope_ambiguous')
        result['latest_observed_member_metric_sums'][metric]={'value':sum(v['value'] for v in values) if complete else None,
            'complete_observed_member_set':complete,'final_cumulative_cost_verified':False,
            'source_samples':[v for v in values if v is not None]}
        if not complete:missing.add('budget_metric_uncollected:'+metric)
    if any(v is None for v in scope['limits'].values()):missing.add('budget_effective_limits_unprovided')
    missing.update({'budget_effective_policy_and_membership_receipt_admission_unverified',
        'budget_actual_cumulative_cost_unobserved',
        'budget_fairness_and_normal_boundary_comparison_unprovided'})
    missing.add('budget_policy_enforcement_effect_unverified')
    if result['actual_enforcement_decisions'] is None:missing.add('budget_actual_enforcement_decisions_unobserved')
    if admission is not None:
        from .sglang_reuse_a_cohort_admission import sglang_reuse_a_cohort_admission
        evaluated=sglang_reuse_a_cohort_admission(scope,admission)
        result['admission']=evaluated
        result['membership_receipts_independently_verified']=evaluated['membership_receipts_independently_verified']
        result['effective_limits_independently_verified']=evaluated['effective_limits_independently_verified']
        result['actual_cumulative_cpu_cost_ns']=evaluated['cumulative_cost']['totals']['cumulative_cpu_cost_ns']
        result['actual_cumulative_gpu_cost_ns']=evaluated['cumulative_cost']['totals']['cumulative_gpu_cost_ns']
        result['fairness_comparison']=evaluated['fairness']['comparison']
        result['boundary_scenario_evaluation']=evaluated['boundary']['scenarios']
        result['activation_violation_candidates']=list(evaluated['activation_violation_candidates'])
        missing.discard('budget_effective_policy_and_membership_receipt_admission_unverified')
        missing.update(evaluated['gaps'])
        missing.add('budget_field_admission_or_enforcement_unverified')
        if evaluated['boundary']['scenarios_complete'] and evaluated['fairness']['comparison'] is not None:
            missing.discard('budget_fairness_and_normal_boundary_comparison_unprovided')
        if evaluated['cumulative_cost']['receipt_complete']:
            # Totals remain input claims until an independent cost verifier is
            # supplied; an aggregate sum cannot be promoted to actual cost.
            missing.add('budget_actual_cumulative_cost_unobserved')
    result['activation_steps']=list(result['series'])
    result['activation_missing']=sorted(missing)
    return result

def validate_budget_records(records):
    """Closed metadata export; unrelated recording/body fields are not accepted."""
    from .sglang_reuse_a_recording_context import _integer
    from .sglang_reuse_a_scheduler_recording import _hash
    if type(records) is not list or len(records)>16:
        raise ValueError('SGLANG_BUDGET_RECORD_SET_INVALID')
    for record in records:
        if (type(record) is not dict or set(record)!={'name','sha256','bytes','summary'}
                or type(record['summary']) is not dict
                or set(record['summary'])!={'context','recording_closed','physical_process_binding_verified',
                    'budget_observations','scheduler_flow','gaps'}):
            raise ValueError('SGLANG_BUDGET_CAPTURE_RECORD_INVALID')
        summary=record['summary']
        if (not _context(summary['context']) or not _hash(record['sha256'])
                or not _integer(record['bytes'],1) or record['bytes']>2*1024**2
                or record['name']!=f"pid-{summary['context']['pid']}-{summary['context']['start_ticks']}.jsonl"
                or any(type(summary[key]) is not bool for key in
                    ('recording_closed','physical_process_binding_verified'))
                or type(summary['gaps']) is not list or len(summary['gaps'])>2048
                or any(type(gap) is not str or re.fullmatch(r'[a-z0-9_:.\-]{1,128}',gap) is None for gap in summary['gaps'])
                or type(summary['budget_observations']) is not list or len(summary['budget_observations'])>2048
                or type(summary['scheduler_flow']) is not list or len(summary['scheduler_flow'])>2048):
            raise ValueError('SGLANG_BUDGET_CAPTURE_RECORD_INVALID')
        for flow in summary['scheduler_flow']:
            if (type(flow) is not dict or set(flow)!={'operation','point','source_pair_verified','call_seq','return_seq','requests'}
                    or not _integer(flow['operation'],1) or type(flow['point']) is not str
                    or type(flow['source_pair_verified']) is not bool
                    or not _integer(flow['call_seq']) or not _integer(flow['return_seq'])
                    or flow['call_seq']>=flow['return_seq']
                    or type(flow['requests']) is not list or len(flow['requests'])>32
                    or any(type(q) is not dict or set(q)!={'native_request_hmac_sha256'}
                        or not _hash(q['native_request_hmac_sha256']) for q in flow['requests'])):
                raise ValueError('SGLANG_BUDGET_CAPTURE_FLOW_INVALID')
        # The actual strict budget row/pair parser is applied even to records
        # marked unclosed/unbound, so they cannot carry unknown data fields.
        from .sglang_reuse_a_scheduler_recording import sglang_reuse_a_parse_budget_observation
        for pair in summary['budget_observations']:
            if (type(pair) is not dict or set(pair)!={'before','after','call_seq','return_seq',
                    'started_ns','finished_ns','source_pair_verified'}
                    or type(pair['source_pair_verified']) is not bool
                    or any(not _integer(pair[k]) for k in ('call_seq','return_seq','started_ns','finished_ns'))
                    or pair['call_seq']>=pair['return_seq'] or pair['started_ns']>pair['finished_ns']):
                raise ValueError('SGLANG_BUDGET_CAPTURE_PAIR_INVALID')
            for row in (pair['before'],pair['after']):
                sglang_reuse_a_parse_budget_observation(row,
                    expected_scope_sha256=row.get('scope_sha256') if type(row) is dict else None,
                    context=summary['context'])


class SglangReuseACohortBudgetExecutor:
    """SGLang-only plugin executor over an injected owned source collector.

    The existing provider executor() interface can select this class. No
    shared factory/configuration or vLLM branch is replaced. The collector
    preserves its private originals; this sink exports validated budget-only
    metadata and never starts, retries or modifies an engine request itself.
    """
    name='stream_buffer'
    version='0.1.0+sglang-owned-cohort-budget'

    def __init__(self,scope,*,policy_values_sha256,collector):
        from .sglang_reuse_a_scheduler_sensor import sglang_reuse_a_budget_scope
        self.scope=sglang_reuse_a_budget_scope(scope)
        if (type(policy_values_sha256) is not str or re.fullmatch('[0-9a-f]{64}',policy_values_sha256) is None
                or not callable(collector)):
            raise ValueError('SGLANG_BUDGET_EXECUTOR_DEPENDENCY_INVALID')
        self.policy_values_sha256=policy_values_sha256;self.collector=collector

    def prepare(self,check,env,values):
        from .sglang_reuse_a_scheduler_sensor import sglang_reuse_a_budget_scope
        if (check.id!='LIF-03' or check.executor!=self.name or env.engine.name!='sglang'
                or env.engine.version!=self.scope['version'] or type(values) is not dict
                or sha256_hex(canonical_json(values))!=self.policy_values_sha256
                or env.ref().model_dump(mode='json')!=self.scope['environment_ref']):
            raise ValueError('SGLANG_BUDGET_EXECUTOR_SCOPE_INVALID')
        # Pure validation only. Main owns target/permission/source installation
        # and actual cohort/membership/clock collection before field execution.
        return {'scope':sglang_reuse_a_budget_scope(self.scope),
            'scope_sha256':sha256_hex(canonical_json(self.scope)),
            'policy_values_sha256':self.policy_values_sha256}

    def run(self,check,env,values,adapter,workdir):
        from pathlib import Path
        from guard.executors.base import EvidenceDraft,DraftArtifact
        from guard.models import DataOrigin,ExecStatus,utcnow
        from guard.runtime.bounded import strict_json
        started=utcnow();prepared=self.prepare(check,env,values)
        try:
            raw=self.collector(prepared)
        except Exception:
            # The Main-owned collector keeps original/private failure details.
            raise ValueError('SGLANG_BUDGET_SOURCE_COLLECTION_UNAVAILABLE') from None
        if type(raw) is not bytes or not 0<len(raw)<=32*1024**2:
            raise ValueError('SGLANG_BUDGET_CAPTURE_INVALID')
        capture=strict_json(raw,limit=32*1024**2)
        base_keys={'schema','scope_sha256','policy_values_sha256','data_origin','records',
            'producer_authenticated','whole_scope_complete'}
        if (type(capture) is not dict or set(capture) not in (base_keys,base_keys|{'admission'})
                or capture['schema']!='guard-sglang-cohort-budget-capture/1'
                or capture['scope_sha256']!=prepared['scope_sha256']
                or capture['policy_values_sha256']!=self.policy_values_sha256
                or type(capture['data_origin']) is not str or capture['data_origin'] not in {'EXAMPLE','DECLARED'}
                or capture['producer_authenticated'] is not False or capture['whole_scope_complete'] is not False
                or type(capture['records']) is not list):
            raise ValueError('SGLANG_BUDGET_CAPTURE_SCOPE_INVALID')
        validate_budget_records(capture['records'])
        admission=capture.get('admission')
        if 'admission' in capture:
            if type(admission) is not dict:
                raise ValueError('SGLANG_BUDGET_CAPTURE_SCOPE_INVALID')
            from .sglang_reuse_a_cohort_admission import validate_budget_admission
            validate_budget_admission(self.scope,admission)
        analysis=sglang_reuse_a_budget_analysis(capture['records'],self.scope,admission=admission)
        path=Path(workdir);path.mkdir(parents=True,exist_ok=True)
        original=path/'sglang_cohort_budget.capture.json';derived=path/'sglang_cohort_budget.analysis.json'
        with original.open('xb') as stream:stream.write(raw)
        with derived.open('xb') as stream:stream.write(canonical_json(analysis))
        observations={key:{'value':analysis[key],'collected':True} for key in
            ('activation_steps','activation_violations','activation_missing','activation_scope_complete')}
        return EvidenceDraft(status=ExecStatus.COMPLETED,data_origin=DataOrigin(capture['data_origin']),
            normal_control={'attempted':False,'succeeded':None},
            challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
            observations=observations,
            artifacts=[DraftArtifact(name=p.name,path=p,collector=self.version) for p in (original,derived)],
            config={'cohort_scope_sha256':prepared['scope_sha256'],'policy_values_sha256':self.policy_values_sha256,
                'cohort_admission_sha256':None if admission is None else sha256_hex(canonical_json(admission)),
                'source_capture_sha256':sha256_hex(raw),'source_manifest_sha256':self.scope['source_manifest_sha256'],
                'request_execution_by_this_source_sink':False},started_at=started,finished_at=utcnow())
