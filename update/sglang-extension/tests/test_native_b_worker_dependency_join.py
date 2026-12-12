"""Original own wrapper/parser bytes -> private trigger join, EXAMPLE only."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import worker_dependency_join as join,loaded_dependencies_observation as raw,sensor,supply
from test_native_b_source_files import produce,RAW
from test_native_b_loaded_dependencies import frame
from test_native_b_live import ENV


def example(tmp_path,monkeypatch,version='0.5.23'):
    release=deepcopy(supply.release(version));release['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']=sha256_hex(RAW)
    monkeypatch.setattr(supply,'release',lambda version:deepcopy(release))
    receipt,capture,original,filename=produce(tmp_path,monkeypatch,version)
    summary=capture['projection']['recordings'][0]['summary'];call=summary['worker_config_references'][0]
    cfg,env=frame(version);c=cfg['artifact_config'];c.update(environment_sha256=ENV['sha256'],expected_context=deepcopy(summary['context']))
    start=call['finished_ns']+1;p=env['packet'];p.update(started_ns=start,finished_ns=start+10,before_finished_ns=start+1,
        after_started_ns=start+9,context_before=deepcopy(summary['context']),context_after=deepcopy(summary['context']))
    p['artifact_packet'].update(environment_sha256=ENV['sha256'],actor_before=deepcopy(summary['context']),
        actor_after=deepcopy(summary['context']),started_ns=start+2,finished_ns=start+8)
    env['config_sha256']=raw.sha(raw.canonical(cfg));p['input_sha256']=env['config_sha256']
    trigger={k:deepcopy(call[k]) for k in ('point','source_module','operation','source_sha256','body_code_sha256','python_load_body_boundary')}
    trigger['source_context']=deepcopy(summary['context'])
    export={'schema':'guard-sglang-worker-dependency-export/1','input_sha256':env['config_sha256'],
        'collector_thread_id':trigger['python_load_body_boundary']['thread_id'],'trigger':trigger,'packet':p}
    encoded=raw.canonical(export)+b'\n'
    args={'export_sha256':raw.sha(encoded),'envelope':env,'config':cfg,'capture':capture,'receipt':receipt,
        'environment_ref':ENV,'target_sha256':'b'*64,'capture_attempt_sha256':'d'*64}
    return encoded,args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_pair_exact_body_receipt_and_same_worker_operation_join_preserve_qualification(version,tmp_path,monkeypatch):
    encoded,args=example(tmp_path,monkeypatch,version);result=join.correlate_worker_dependency_export(encoded,**args)
    assert result['same_sealed_worker_operation_verified'] and len(result['matched_worker_returns'])==1
    assert not result['whole_check_verified'] and not result['actual_device_completion_verified']
    assert not result['logical_attempt_association_authenticated'] and not result['entire_process_coverage_verified']
    assert result['data_origin']=='EXAMPLE'


@pytest.mark.parametrize('damage',['physical','pair','END','install','time','operation','foreign-source','ambiguous'])
def test_missing_real_worker_boundary_never_filled_from_matching_PID_or_value(tmp_path,monkeypatch,damage):
    encoded,args=example(tmp_path,monkeypatch);records=args['capture']['projection']['recordings'];s=records[0]['summary'];call=s['worker_config_references'][0]
    if damage=='physical':s['physical_process_binding_verified']=False
    if damage=='pair':call['source_pair_verified']=False
    if damage=='END':s['recording_closed']=False
    if damage=='install':s['observer_installations'][sensor.MODEL_RUNNER]=False
    if damage=='time':call['finished_ns']=args['envelope']['packet']['started_ns']+1
    if damage=='operation':call['operation']+=1
    if damage=='foreign-source':s['source_modules_rejected'].append(sensor.MODEL_RUNNER)
    if damage=='ambiguous':other=deepcopy(records[0]);other['sha256']='0'*64;records.append(other)
    result=join.correlate_worker_dependency_export(encoded,**args)
    assert not result['same_sealed_worker_operation_verified'] and result['missing']
    assert result['export_review']['dependency_review']['facts'] and not result['whole_check_verified']


def test_exact_repeated_bytes_are_one_read_and_unrelated_empty_process_keeps_its_gap(tmp_path,monkeypatch):
    encoded,args=example(tmp_path,monkeypatch);records=args['capture']['projection']['recordings'];records.append(deepcopy(records[0]))
    aux=deepcopy(records[0]);aux['sha256']='1'*64;aux['summary']['context']['pid']+=1
    aux['summary']['worker_config_references']=[];aux['summary']['gaps']=['EXAMPLE-auxiliary-role-unresolved'];records.append(aux)
    result=join.correlate_worker_dependency_export(encoded,**args)
    assert result['same_sealed_worker_operation_verified'] and len(result['matched_worker_returns'])==1
    assert result['repeated_identical_match_rows']==1
    assert result['original_recording_inventory'][-1]['original_gaps']==['EXAMPLE-auxiliary-role-unresolved']
    assert not result['empty_auxiliary_processes_exempted'] and not result['entire_process_coverage_verified']


@pytest.mark.parametrize('damage',['attempt','config-list','record-list','install-list','call-list','call-clock'])
def test_scope_and_malformed_original_shapes_are_clean_rejections(tmp_path,monkeypatch,damage):
    encoded,args=example(tmp_path,monkeypatch);record=args['capture']['projection']['recordings'][0]
    if damage=='attempt':args['capture_attempt_sha256']='0'*64
    if damage=='config-list':args['config']=[]
    if damage=='record-list':args['capture']['projection']['recordings']=[[]]
    if damage=='install-list':record['summary']['observer_installations']=[]
    if damage=='call-list':record['summary']['worker_config_references']=[[]]
    if damage=='call-clock':record['summary']['worker_config_references'][0]['finished_ns']=[]
    with pytest.raises(ValueError,match='UNVERIFIED'):join.correlate_worker_dependency_export(encoded,**args)
