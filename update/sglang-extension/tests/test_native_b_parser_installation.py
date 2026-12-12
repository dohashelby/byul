"""Actual OWN parser producer + selected-installation I/O examples, not engine."""
from copy import deepcopy
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import installation_consumption as host,installation
from guard_sglang.native_b import sensor
from test_native_b_config_parser_delegation import GETTER
import test_native_b_supply_analysis as source
from test_native_b_installation import world


def frame(tmp_path,monkeypatch,version):
    monkeypatch.setattr(source,'GETTER',GETTER);capture=source.produce(tmp_path,monkeypatch,version)
    cfg,_,packet,envelope=world(version);cfg['environment_sha256']=packet['environment_sha256']=source.ENV['sha256']
    chosen=cfg['source_files'][0];chosen.update(relative='sglang/srt/utils/hf_transformers/config.py',sha256=sha256_hex(GETTER))
    packet['source_files'][0].update(relative_sha256=installation.reader.sha(chosen['relative'].encode()),sha256=chosen['sha256'])
    packet['source_files'][0]['bytes']=len(GETTER);packet['source_files'][0]['identity'][5]=len(GETTER)
    envelope['stdin_sha256']=installation.reader.sha(installation.canonical(cfg))
    mapping=[{'module':sensor.HF_CONFIG,'root':chosen['root'],'relative':chosen['relative']}]
    args={'config':cfg,'module_files':mapping,'environment_ref':source.ENV,'target_sha256':'b'*64,
        'launch_argv_sha256':'7'*64,'capture_attempt_sha256':'d'*64}
    return capture,envelope,args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_in_worker_scope_source_byte_reader_matches_actual_parser_child_once(version,tmp_path,monkeypatch):
    capture,envelope,args=frame(tmp_path,monkeypatch,version)
    result=host.correlate_installation_consumption(capture,envelope,**args)
    assert result['selected_python_body_to_installed_file_correspondence_complete']
    fact,=result['observations'];assert fact['point']=='HfModelConfigParser.parse'
    assert fact['module']==sensor.HF_CONFIG and fact['actual_python_body_return_observed']
    assert fact['selected_installed_source_digest_matches'] and fact['parser_call_index']==1
    assert fact['operation_scope']=='parent_consumption_operation' and fact['operation']==fact['parent_operation']
    assert fact['parser_child_correspondence']['same_getter_parser_input_and_return_observed']
    assert not fact['import_authorization_verified'] and not fact['actual_loaded_module_file_identity_verified']
    assert not fact['source_file_read_brackets_body_call_verified'] and not result['whole_scope_complete']
    assert 'EXAMPLE-not-retained' not in repr(result)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('gap',['body','legacy','actor','source','approval','cleanup'])
def test_missing_body_or_source_and_declared_byte_mismatch_never_fill_authorization(version,gap,tmp_path,monkeypatch):
    capture,envelope,args=frame(tmp_path,monkeypatch,version);summary=capture['projection']['recordings'][0]['summary']
    if gap in ('body','legacy'):
        for call in summary['consumption_calls']:
            if gap=='body':call['actual_body_execution_observed']=False
            else:call['config_derivation'].pop('parser_delegation',None)
    elif gap=='actor':summary['context']={**summary['context'],'pid':summary['context']['pid']+1}
    elif gap in ('source','approval'):
        file=envelope['packet']['source_files'][0]
        if gap=='source':file.update(sha256='0'*64,approved_digest_matches=False)
        else:
            args['config']['source_files'][0]['sha256']='0'*64;file['approved_digest_matches']=False
            envelope['stdin_sha256']=installation.reader.sha(installation.canonical(args['config']))
    else:envelope['transport_report']['cleanup_errors']=['OWNED_FINISH_UNCONFIRMED']
    result=host.correlate_installation_consumption(capture,envelope,**args)
    assert not result['selected_python_body_to_installed_file_correspondence_complete'] and result['missing']
    assert not result['actual_import_authorization_verified'] and not result['whole_scope_complete']
    if gap in ('source','approval'):
        assert result['observations'] and not result['observations'][0]['selected_installed_source_digest_matches']
    elif gap=='cleanup':assert result['observations'] # Independent observed facts remain unqualified overall.
    else:assert not result['observations']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_identical_same_recording_is_one_parser_fact_and_conflicting_projection_rejects(version,tmp_path,monkeypatch):
    capture,envelope,args=frame(tmp_path,monkeypatch,version);records=capture['projection']['recordings']
    records.append(deepcopy(records[0]));result=host.correlate_installation_consumption(capture,envelope,**args)
    assert len(result['observations'])==1 and result['identical_replayed_body_rows_omitted']==1
    call=next(c for c in records[1]['summary']['consumption_calls'] if c['config_derivation']['parser_delegation']['calls'])
    call['python_flags']['ignore_environment']=1-call['python_flags']['ignore_environment']
    with pytest.raises(ValueError,match='CONFLICTING_ORIGINAL'):host.correlate_installation_consumption(capture,envelope,**args)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal','body-missing','image','scope','caller-pid'])
def test_actual_existing_worker_export_gates_selected_PID_installation_input(version,case,tmp_path,monkeypatch):
    from test_native_b_worker_dependency_join import example
    encoded,primary=example(tmp_path,monkeypatch,version);cfg=primary['config']['artifact_config']
    policy=world(version)[0]
    for key in ('expected_context','expected_mount_namespace'):policy.pop(key)
    for key in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind'):policy[key]=cfg[key]
    image=cfg['image_proof_sha256']
    if case=='body-missing':
        for row in primary['capture']['projection']['recordings']:row['summary']['worker_config_references'][0]['source_pair_verified']=False
    elif case=='image':image='0'*64
    elif case=='scope':policy['attempt_sha256']='0'*64
    elif case=='caller-pid':policy['expected_context']=cfg['expected_context']
    if case in ('image','scope','caller-pid'):
        with pytest.raises(ValueError,match='SCOPE_UNVERIFIED'):
            host.prepare_worker_installation(encoded,primary_kwargs=primary,installation_policy=policy,expected_image_proof_sha256=image)
        return
    result=host.prepare_worker_installation(encoded,primary_kwargs=primary,installation_policy=policy,expected_image_proof_sha256=image)
    assert result['installation_input_ready']==(case=='normal')
    if case=='normal':
        assert result['config']['expected_context']==cfg['expected_context']
        assert result['config']['expected_mount_namespace']==cfg['expected_mount_namespace']
        assert result['input_sha256']==installation.installation_contract(result['config'])['stdin_sha256']
        assert result['config']['source_files']==policy['source_files'] # No observed self-approval.
    else:assert result['config'] is None and result['input_sha256'] is None
    assert not result['approval_origin_authenticated'] and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_fixed_installation_producer_missing_IO_is_consumed_without_an_inventory_fallback(version,tmp_path,monkeypatch):
    from importlib.resources import files
    import os,sys,tempfile
    from guard_sglang.native_b import process_observation
    capture,envelope,args=frame(tmp_path,monkeypatch,version)
    with tempfile.TemporaryDirectory(prefix='owned-b88-') as directory:
        cfg=deepcopy(args['config'])
        if sys.platform=='linux':
            cfg['expected_context']=process_observation.inspect_process(os.getpid())['context']
            cfg['expected_mount_namespace']=os.stat('/proc/self/ns/mnt').st_ino
            cfg['roots'][0]['path']=directory+'/not-installed' # Owned missing root only.
        else:cfg['expected_context']['pid']=os.getpid() # Fixed helper explicitly unsupported before any file read.
        args['config']=cfg;envelope['stdin_sha256']=installation.reader.sha(installation.canonical(cfg))
        original=installation.reader.collect_installation(cfg,process_source=files('guard_sglang.native_b').joinpath('process_observation.py').read_bytes())
        envelope['packet']=original
        result=host.correlate_installation_consumption(capture,envelope,**args)
    assert result['missing'] and not result['selected_python_body_to_installed_file_correspondence_complete']
    assert not result['actual_import_authorization_verified'] and not result['observations']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_Main_record_source_consumer_accepts_child_metadata_without_whole_approval(version,tmp_path,monkeypatch):
    from guard_sglang.supply_native import link_record_source_execution
    capture,envelope,args=frame(tmp_path,monkeypatch,version)
    observed=host.correlate_installation_consumption(capture,envelope,**args)
    cfg=args['config'];selected=cfg['source_files'][0];file=envelope['packet']['source_files'][0]
    # Finite independent-file-review I/O double only. The original RECORD
    # producer/read-boundary tests remain separate; no current image or
    # source-file authorization is inferred from this consumer calibration.
    root=cfg['roots'][0]['path'];record_review={'file_observations':[{
        'selected_path_sha256':sha256_hex((root+'/'+selected['relative']).encode()),
        'observed_file_identity':file['identity'],'context':cfg['expected_context'],
        'complete_file_digest_matches_record':True,'actual_size_matches_record':True,
        'actual_complete_file_sha256':file['sha256'],'packet_sha256':'f'*64}]}
    linked=link_record_source_execution(record_review,observed,cfg,args['module_files'])
    row,=linked['links'];assert row['module']==sensor.HF_CONFIG
    assert row['body_code_sha256']==observed['observations'][0]['body_code_sha256']
    assert not linked['unlinked_approved_modules'] and not linked['whole_scope_complete']
    assert not observed['actual_import_authorization_verified']
