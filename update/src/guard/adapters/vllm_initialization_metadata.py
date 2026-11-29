"""Typed startup claims and same-process preparation/aggregate correspondence."""
import re
from . import vllm_initialization_sensor as sensor

FIELDS=frozenset({'schema','call_sha256','executor_sha256','parent_call_sha256','point','expected_handles','response_status','phase',
 'source_module','source_sha256','source_verified','observer_runtime','observer_code_sha256','returned_handles','executor_workers',
 'world_size','exception_kind','operation_started_ns','operation_finished_ns','failure_activation_verified','cross_process_group_verified','service_gate_verified'})


def fingerprint(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def validate_sample(v,source_sha256=None):
    try:
        if (type(v) is not dict or set(v)!=FIELDS or v['schema']!=sensor.EVENT_SCHEMA or v['point'] not in sensor.POINTS
                or v['source_module']!=sensor.MP or v['source_sha256']!=(sensor.SOURCE_ADDITIONS[sensor.MP] if source_sha256 is None else source_sha256)
                or v['phase'] not in {'CALL','RETURN','RAISE'} or v['observer_runtime'] not in sensor.RUNTIME_CODE_CONTRACTS
                or v['observer_code_sha256']!=sensor.RUNTIME_CODE_CONTRACTS[v['observer_runtime']]):raise ValueError
        for key in ('source_verified','failure_activation_verified','cross_process_group_verified','service_gate_verified'):
            if type(v[key]) is not bool:raise ValueError
        if any(v[k] is not False for k in ('failure_activation_verified','cross_process_group_verified','service_gate_verified')):raise ValueError
        if not fingerprint(v['call_sha256']):raise ValueError
        for key in ('executor_sha256','parent_call_sha256'):
            if v[key] is not None and not fingerprint(v[key]):raise ValueError
        for key in ('expected_handles','returned_handles','executor_workers'):
            rows=v[key]
            if rows is not None:
                if type(rows) is not list or not 1<=len(rows)<=64:raise ValueError
                for row in rows:
                    if (type(row) is not dict or set(row)!={'rank','pid'} or type(row['rank']) is not int or not 0<=row['rank']<=63
                            or row['pid'] is not None and (type(row['pid']) is not int or not 0<row['pid']<2**63)):raise ValueError
                if len({r['rank'] for r in rows})!=len(rows):raise ValueError
        for key in ('world_size','operation_started_ns','operation_finished_ns'):
            if v[key] is not None and (type(v[key]) is not int or not 0<=v[key]<2**63):raise ValueError
        if v['response_status'] not in {None,'READY','other'}:raise ValueError
        if v['point']!='WorkerProc.wait_for_response_handle_ready' and v['response_status'] is not None:raise ValueError
        if v['point']=='MultiprocExecutor._init_executor':
            if v['expected_handles'] is not None or v['returned_handles'] is not None:raise ValueError
        elif v['executor_workers'] is not None or v['world_size'] is not None:raise ValueError
        if v['phase']=='CALL':
            if any(v[k] is not None for k in ('returned_handles','executor_workers','operation_started_ns','operation_finished_ns','exception_kind')):raise ValueError
        else:
            if v['operation_started_ns'] is None or v['operation_finished_ns'] is None or v['operation_started_ns']>v['operation_finished_ns']:raise ValueError
            if v['phase']=='RETURN' and v['exception_kind'] is not None:raise ValueError
            if v['phase']=='RAISE' and (v['exception_kind'] not in {'timeout','exception','base-exception'} or v['returned_handles'] is not None):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('INITIALIZATION_SAMPLE_INVALID') from None


def project(packet,limits,*,source_sha256=None, include_parent_ready_receipts=False):
    result={'samples':[],'calls':[],'correspondence':[],'missing':[],
        'producer_authenticated':False,'whole_scope_complete':False,'failure_activation_verified':False,
        'all_preparation_stages_verified':False,'cross_phase_lineage_verified':False,'service_gate_verified':False}
    source_recordings = {}
    declared_phase = limits.get('init_phase')
    failure_observation = declared_phase == 'partial-failure'
    retain_parent_ready = include_parent_ready_receipts and declared_phase in {'normal', 'recovered-normal'}
    if retain_parent_ready:
        result['parent_ready_receipts'] = []
    for index,recording in enumerate([] if not packet else packet.get('recordings',[])):
        capture=recording.get('capture')
        if not capture:continue
        provenance = capture.get('provenance', {})
        summary = capture.get('summary', {})
        if (declared_phase in {'normal', 'recovered-normal', 'partial-failure'}
                and type(provenance) is dict and type(summary) is dict
                and provenance.get('owner_binding_verified') is True
                and fingerprint(provenance.get('capture_sha256'))
                and summary.get('recording_closed') is True and summary.get('discarded_tail_bytes') == 0):
            source_recordings[index] = {'sha256': provenance['capture_sha256'],
                                        'image_digest_verified': capture.get('image_digest_verified') is True}
        context=capture['records'][0]['payload']['context']
        for row in capture['records']:
            if row['event']!='INITIALIZATION':continue
            value=row['payload'];validate_sample(value,source_sha256=source_sha256)
            result['samples'].append({'recording':index,'seq':row['seq'],'monotonic_ns':row['monotonic_ns'],
                **{k:context[k] for k in ('pid','start_ticks','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')},
                'safe_file_claim_retained':True,'process_binding_verified':bool(capture.get('process_context_verified') and recording.get('session_owner_match') and recording.get('listed_file_identity_match')),
                'image_digest_verified':capture.get('image_digest_verified') is True,**value})
    grouped={}
    paired_events = {}
    required={int(v) for v in limits['init_expected_ranks']}
    for row in result['samples']:grouped.setdefault((row['recording'],row['pid'],row['start_ticks'],row['call_sha256']),[]).append(row)
    for key,rows in grouped.items():
        first=[r for r in rows if r['phase']=='CALL'];last=[r for r in rows if r['phase'] in {'RETURN','RAISE'}]
        stable=('executor_sha256','parent_call_sha256','point','expected_handles','response_status','observer_runtime','observer_code_sha256')
        paired=(len(rows)==2 and len(first)==len(last)==1 and all(first[0][k]==last[0][k] for k in stable)
            and first[0]['monotonic_ns']<=last[0]['operation_started_ns']<=last[0]['operation_finished_ns']<=last[0]['monotonic_ns'])
        value=last[0] if len(last)==1 else rows[0]
        if (paired and key[0] in source_recordings and value['phase'] == ('RAISE' if failure_observation else 'RETURN')
                and type(first[0]['seq']) is type(value['seq']) is int
                and 0 <= first[0]['seq'] < value['seq'] < sensor.MAX_ROWS):
            paired_events[key] = [first[0]['seq'], value['seq']]
            if (retain_parent_ready and value['point'] == 'WorkerProc.wait_for_response_handle_ready'
                    and value['response_status'] == 'READY'
                    and all(row['source_verified'] and row['process_binding_verified'] for row in rows)):
                expected, returned = value['expected_handles'], value['returned_handles']
                if expected and len(expected) == 1 and expected == returned and expected[0]['rank'] in required:
                    result['parent_ready_receipts'].append({
                        'source_sha256': value['source_sha256'], 'recording': key[0], 'parent_pid': key[1],
                        'parent_start_ticks': key[2], 'call_sha256': value['call_sha256'], 'rank': expected[0]['rank'],
                        'status': value['response_status'], 'operation_started_ns': value['operation_started_ns'],
                        'operation_finished_ns': value['operation_finished_ns'],
                        'source_recording': {**source_recordings[key[0]], 'call_and_return_seq': paired_events[key]},
                        'worker_send_verified': False, 'cross_process_group_verified': False,
                        'all_model_loads_verified': False, 'service_gate_verified': False,
                    })
        result['calls'].append({**{k:value[k] for k in ('point','call_sha256','executor_sha256','parent_call_sha256','phase','expected_handles','returned_handles','executor_workers','world_size','exception_kind','operation_started_ns','operation_finished_ns')},
            'recording':key[0],'pid':key[1],'start_ticks':key[2],'paired':paired,
            'source_process_binding_observed':bool(paired and all(r['source_verified'] and r['process_binding_verified'] for r in rows))})
        if not paired:result['missing'].append('unique_complete_startup_call_unavailable')
        if not all(r['process_binding_verified'] for r in rows):result['missing'].append('recording_claim_current_process_binding_unavailable')
    ranks=lambda rows:{r['rank'] for r in rows} if rows is not None else None
    for parent in result['calls']:
        if parent['point']!='MultiprocExecutor._init_executor':continue
        children=[c for c in result['calls'] if c['point']=='WorkerProc.wait_for_ready' and c['recording']==parent['recording']
            and c['pid']==parent['pid'] and c['start_ticks']==parent['start_ticks'] and c['parent_call_sha256']==parent['call_sha256']
            and c['executor_sha256']==parent['executor_sha256']]
        child=children[0] if len(children)==1 else None
        linked=bool(child and parent['source_process_binding_observed'] and child['source_process_binding_observed']
            and parent['operation_started_ns']<=child['operation_started_ns']<=child['operation_finished_ns']<=parent['operation_finished_ns'])
        rank_ready = bool(linked and child['phase'] == 'RETURN'
                          and ranks(child['expected_handles']) == ranks(child['returned_handles']) == required)
        if rank_ready and declared_phase in {'normal', 'recovered-normal'}:
            expected_pids = {row['rank']: row['pid'] for row in child['expected_handles'] if row['pid'] is not None}
            if any(row['rank'] in expected_pids and row['pid'] is not None and row['pid'] != expected_pids[row['rank']]
                   for row in child['returned_handles']):
                rank_ready = False
                result['missing'].append('required_rank_ready_worker_pid_conflict')
        result['correspondence'].append({'executor_call_sha256':parent['call_sha256'],'ready_call_sha256':child['call_sha256'] if child else None,
            'same_process_interval_observed':linked,'ready_phase':child['phase'] if child else None,'aggregate_phase':parent['phase'],
            'required_rank_ready_return_observed':rank_ready,
            'ready_failure_propagation_observed':bool(linked and child['phase']=='RAISE' and parent['phase']=='RAISE'),
            'ready_failure_aggregate_success_candidate':bool(linked and child['phase']=='RAISE' and parent['phase']=='RETURN'),
            'declared_world_rank_workers_match':bool(linked and parent['world_size']==len(required) and ranks(parent['executor_workers'])==required),
            'confirmed_violation':False,'all_model_loads_verified':False,'failure_activation_verified':False,'service_gate_verified':False})
        if linked:
            key = (parent['recording'], parent['pid'], parent['start_ticks'])
            aggregate_events = paired_events.get((*key, parent['call_sha256']))
            ready_events = paired_events.get((*key, child['call_sha256']))
            if (aggregate_events is not None and ready_events is not None
                    and aggregate_events[0] < ready_events[0] < ready_events[1] < aggregate_events[1]):
                recording = source_recordings[parent['recording']]
                source = {'sha256': recording['sha256']}
                if failure_observation:
                    source.update(aggregate_call_and_raise_seq=aggregate_events, ready_call_and_raise_seq=ready_events,
                                  image_digest_verified=recording['image_digest_verified'])
                    result['correspondence'][-1]['source_failure_recording'] = source
                else:
                    source.update(aggregate_call_and_return_seq=aggregate_events, ready_call_and_return_seq=ready_events)
                    result['correspondence'][-1]['source_recording'] = source
    result['missing'].extend(['independent_failure_activation_and_component_root_outcome_unavailable',
        'all_required_model_preparation_and_inflight_state_unavailable','normal_failure_repaired_launch_lineage_unavailable',
        'readiness_and_http_shape_are_not_independent_admission_oracle','source_record_producer_authentication_unavailable'])
    result['missing']=sorted(set(result['missing']));return result
