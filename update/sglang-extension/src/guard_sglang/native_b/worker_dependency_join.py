"""Join a private dependency export to one original qualified worker return.

Uses the existing bound native-capture consumer; metadata, shared PID/value,
wrapper RETURN or a source declaration alone cannot supply the join.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import loaded_dependencies,sensor,supply
from .supply_analysis import _bound,_version
from .process_observation import _context,_hash

TRIGGER_SENSORS=frozenset({'30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4','fc78e83e2b2b5ec20c676f3fc8f072ca222c4d3508158da359d28b0497f0305e','53560a1c681874283616575bd1d1feaad325ad35239ccc750efa71c0be4044f2'})


def correlate_worker_dependency_export(export_raw,*,export_sha256,envelope,config,capture,receipt,
        environment_ref,target_sha256,capture_attempt_sha256):
    supply.validate_supply_receipt(receipt)
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    export=loaded_dependencies.project_worker_dependency_export(export_raw,export_sha256=export_sha256,envelope=envelope,config=config)
    c=config['artifact_config']
    if (receipt['slot']!='supconsumption' or receipt['version']!=c['version'] or _version(capture)!=c['version']
            or receipt['session']!=projection.get('session') or capture['receipt_sha256']!=sha256_hex(canonical_json(receipt))
            or capture['binding_sha256']!=c['binding_sha256'] or c['environment_sha256']!=environment_ref['sha256']
            or c['target_sha256']!=target_sha256 or c['attempt_sha256']!=capture_attempt_sha256
            or (capture['data_origin']=='EXAMPLE')!=(c['input_kind']=='EXAMPLE')):
        raise ValueError('SGLANG_WORKER_DEPENDENCY_JOIN_SCOPE_UNVERIFIED')
    trigger=export['original_trigger'];matches=[];seen=set();repeated=0;inventories=[]
    gaps=set(export['dependency_review']['collection_gaps'])
    source_supported=receipt['assets']['guard_supply_sensor.py']['sha256'] in TRIGGER_SENSORS
    if not source_supported:gaps.add('worker_dependency_trigger_producer_source_unverified')
    for record in projection['recordings']:
        if (type(record) is not dict or not _hash(record.get('sha256')) or type(record.get('summary')) is not dict):
            raise ValueError('SGLANG_WORKER_DEPENDENCY_RECORD_UNVERIFIED')
        summary=record['summary'];record_gaps=deepcopy(summary.get('gaps',[]))
        if (not _context(summary.get('context')) or type(record_gaps) is not list or len(record_gaps)>256
                or any(type(g) is not str for g in record_gaps)
                or type(summary.get('observer_installations',{})) is not dict
                or any(type(summary.get(k,[])) is not list or any(type(v) is not str for v in summary.get(k,[]))
                    for k in ('source_modules_observed','source_modules_rejected'))
                or type(summary.get('worker_config_references',[])) is not list
                or len(summary.get('worker_config_references',[]))>2048):
            raise ValueError('SGLANG_WORKER_DEPENDENCY_RECORD_UNVERIFIED')
        inventories.append({'recording_sha256':record['sha256'],'context':deepcopy(summary['context']),
            'original_gaps':record_gaps,'physical_process_binding_verified':summary.get('physical_process_binding_verified') is True})
        if trigger is None or not source_supported:continue
        eligible=bool(summary['context']==c['expected_context'] and summary.get('physical_process_binding_verified') is True
            and summary.get('recording_closed') is True and summary.get('observer_installations',{}).get(sensor.MODEL_RUNNER) is True
            and sensor.MODEL_RUNNER in summary.get('source_modules_observed',[])
            and sensor.MODEL_RUNNER not in summary.get('source_modules_rejected',[]))
        if not eligible:continue
        for call in summary.get('worker_config_references',[]):
            if type(call) is not dict:raise ValueError('SGLANG_WORKER_DEPENDENCY_CALL_UNVERIFIED')
            if (call.get('source_pair_verified') is not True or call.get('phase')!='RETURN'
                    or any(call.get(k)!=trigger[k] for k in ('point','source_module','operation','source_sha256','body_code_sha256'))
                    or call.get('python_load_body_boundary')!=trigger['python_load_body_boundary']):
                continue
            if any(type(call.get(k)) is not int or call[k]<0 for k in ('started_ns','finished_ns')):
                raise ValueError('SGLANG_WORKER_DEPENDENCY_CALL_UNVERIFIED')
            if not (call['started_ns']<=trigger['python_load_body_boundary']['entered_ns']
                        <=trigger['python_load_body_boundary']['returned_ns']<=call['finished_ns']<=envelope['packet']['started_ns']):
                continue
            identity=(record['sha256'],canonical_json(summary['context']),call['operation'])
            if identity in seen:repeated+=1;continue
            seen.add(identity)
            matches.append({'recording_sha256':record['sha256'],'context':deepcopy(summary['context']),
                'original_recording_gaps':record_gaps,'operation':call['operation'],'point':call['point'],
                'source_sha256':call['source_sha256'],'body_code_sha256':call['body_code_sha256'],
                'started_ns':call['started_ns'],'finished_ns':call['finished_ns'],
                'python_load_body_boundary':deepcopy(call['python_load_body_boundary'])})
    if len(matches)!=1:gaps.add('worker_dependency_unique_sealed_load_return_unverified')
    if trigger is None:gaps.add('worker_dependency_selected_load_trigger_unobserved')
    return {'schema':'guard-sglang-sealed-worker-dependency-correspondence/1','version':c['version'],
        'data_origin':capture['data_origin'],'export_review':export,'matched_worker_returns':matches,
        'same_sealed_worker_operation_verified':bool(len(matches)==1 and not gaps),
        'original_recording_inventory':inventories,'original_projection_gaps':deepcopy(projection.get('gaps',[])),
        'repeated_identical_match_rows':repeated,'missing':sorted(gaps),
        'logical_attempt_association_authenticated':False,
        'attempt_association_source':'selected Main argument and shared binding; attempt is not a native journal field',
        'empty_auxiliary_processes_exempted':False,'entire_process_coverage_verified':False,
        'deployment_or_import_authorized':False,'actual_device_completion_verified':False,'whole_check_verified':False}
