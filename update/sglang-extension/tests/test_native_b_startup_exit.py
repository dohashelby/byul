"""Own wire/examples; historical collection never becomes a live capture."""
import base64
from copy import deepcopy
from itertools import count
import json
import stat
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import startup_exit as consumer,startup_exit_observation as reader
from guard_sglang.native_b import process_analysis,process_observation,initialization
from test_native_b_process import world_process
from test_native_b_startup_cause import produce


def example(tmp_path,monkeypatch,version='0.5.23',closed=False,*,clock=None):
    if clock is None:
        clock=count(start=1000,step=100).__next__
    receipt,_,_,raw,_,_,_,_=produce(tmp_path,monkeypatch,version=version,clock=clock)
    if not closed:raw=b''.join(raw.splitlines(keepends=True)[:-1])
    _,process_envelope,watch=world_process()
    process_packet=process_envelope['packet'];identity=process_packet['observed_identity']
    config=consumer.prepare_startup_exit_collection(identity,receipt,**{k:watch[k] for k in
        ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')})
    watch=config['watch'];process_packet.update(version=version)
    rows=[json.loads(line) for line in raw.splitlines()];first=rows[0]['monotonic_ns'];last=rows[-1]['monotonic_ns']
    for name in ('observed_identity','current_identity_after_watch'):
        if process_packet[name] is not None:
            process_packet[name]['observed_started_ns']=first-4;process_packet[name]['observed_finished_ns']=first-3
    identity=process_packet['observed_identity']
    process_packet.update(watch_started_ns=first+3,watch_finished_ns=last+3,exit_between_monotonic_ns=[first+4,last+2])
    prefix=raw.splitlines(keepends=True)[0]
    inode=[1,2,identity['context']['uid'],stat.S_IFREG|0o600,1,len(prefix),1,1]
    final=[*inode[:5],len(raw),2,2];directory=[1,3,identity['context']['uid'],stat.S_IFDIR|0o700,2,0,1,1]
    packet={'schema':reader.SCHEMA,'input_sha256':sha256_hex(canonical_json(config)),
        'receipt_sha256':config['receipt_sha256'],'started_ns':first-5,'finished_ns':last+7,'last_stage':'retained_file_read',
        'actor_before':deepcopy(identity),'actor_after_open':deepcopy(identity),'watch_packet':process_packet,
        'directory_identity_before':directory,'directory_identity_after':deepcopy(directory),
        'file_identity_before':inode,'file_identity_after':final,
        'prefix_sha256':sha256_hex(prefix),'prefix_bytes':len(prefix),'prefix_read_finished_ns':first+1,
        'recording_sha256':sha256_hex(raw),'recording_bytes':len(raw),'recording_base64':base64.b64encode(raw).decode(),
        'read_started_ns':last+4,'read_finished_ns':last+6,'gaps':[],
        'current_actor_binding_after_exit_verified':False,'writer_of_all_bytes_authenticated':False,
        'exit_cause_verified':False,'cleanup_verified':False,'whole_scope_complete':False}
    packet['actor_after_open'].update(observed_started_ns=first+1,observed_finished_ns=first+2)
    envelope={k:deepcopy(v) for k,v in process_envelope.items() if k not in ('packet','source_before_sha256','source_after_sha256','stdin_sha256')}
    envelope.update(source_before_sha256=consumer.SOURCE_SHA256,source_after_sha256=consumer.SOURCE_SHA256,
        process_source_before_sha256=reader.PROCESS_SHA256,process_source_after_sha256=reader.PROCESS_SHA256,
        stdin_sha256=sha256_hex(canonical_json(config)),packet=packet,data_origin='EXAMPLE')
    return config,receipt,envelope,raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('closed',[False,True])
def test_retained_original_prefix_and_exit_keep_historical_qualification(tmp_path,monkeypatch,version,closed):
    config,receipt,envelope,raw=example(tmp_path,monkeypatch,version,closed)
    recipe=consumer.startup_exit_collection_contract(config,receipt)
    result=recipe['project'](envelope);summary=result['facts']['historical_recording_summary']
    assert result['collection_usable'] and summary and summary['recording_closed']==closed
    assert summary['physical_process_binding_verified'] is False
    assert bool('recording_end_unobserved' in summary['gaps']) is not closed
    assert summary['startup_cause_calls'] and summary['startup_process_ends']
    assert result['facts']['original_recording_sha256']==sha256_hex(raw)
    assert not result['facts']['writer_of_all_bytes_authenticated']
    assert not result['whole_scope_complete'] and result['observations']['activation_violations']['value'] is None
    assert isinstance(result['observations']['activation_steps']['value'],list)
    assert not result['observations']['activation_scope_complete']['value']
    assert json.loads(json.dumps(result))==result and 'EXAMPLE-sensitive' not in repr(result)


@pytest.mark.parametrize('damage',['source','dependency','stdin','receipt','wire-list','actor','privilege','invented-exit',
    'prefix','raw-hash','raw-extra','clock','foreign-field','unknown-gap','unknown-stage'])
def test_bad_wire_identity_source_or_fabricated_effect_rejected(tmp_path,monkeypatch,damage):
    config,receipt,env,raw=example(tmp_path,monkeypatch);p=env['packet']
    if damage=='source':env['source_after_sha256']='0'*64
    elif damage=='dependency':env['process_source_after_sha256']='0'*64
    elif damage=='stdin':env['stdin_sha256']='0'*64
    elif damage=='receipt':p['receipt_sha256']='0'*64
    elif damage=='wire-list':env['packet']=[]
    elif damage=='actor':p['actor_after_open']['context']['start_ticks']+=1
    elif damage=='privilege':p['actor_after_open']['image_source_approved']=True
    elif damage=='invented-exit':p['current_actor_binding_after_exit_verified']=True
    elif damage=='prefix':p['prefix_sha256']='0'*64
    elif damage=='raw-hash':p['recording_sha256']='0'*64
    elif damage=='raw-extra':p['recording_base64']+='!'
    elif damage=='clock':p['read_started_ns']=p['finished_ns']+1
    elif damage=='foreign-field':p['prompt']='EXAMPLE-never-allowed'
    elif damage=='unknown-gap':p['gaps']=[{}]
    else:p['last_stage']=[]
    with pytest.raises(ValueError):consumer.project_startup_exit(env,config=config,receipt=receipt)


@pytest.mark.parametrize('damage',['transport','cleanup','binding','observer','mode','inode','event-after-exit'])
def test_partial_original_is_preserved_but_not_qualified(tmp_path,monkeypatch,damage):
    config,receipt,env,raw=example(tmp_path,monkeypatch);p=env['packet']
    if damage=='transport':env['transport_report']['capture_complete']=False
    elif damage=='cleanup':env['transport_report']['cleanup_errors']=['EXAMPLE-owned-cleanup-not-confirmed']
    elif damage=='binding':env['binding_after_sha256']='0'*64
    elif damage=='observer':env['observer_after']['start_ticks']+=1
    elif damage=='mode':p['file_identity_after'][3]=stat.S_IFREG|0o644
    elif damage=='inode':p['file_identity_after'][1]+=1
    else:p['watch_packet']['exit_between_monotonic_ns'][1]=p['prefix_read_finished_ns']+4
    result=consumer.project_startup_exit(env,config=config,receipt=receipt)
    assert not result['collection_usable'] and result['collection_gaps']
    assert result['facts']['original_recording_sha256']==sha256_hex(raw)
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('damage',['session','path','filename','header','timeout','extra'])
def test_preparation_cannot_select_another_path_source_or_attempt(tmp_path,monkeypatch,damage):
    config,receipt,_,_=example(tmp_path,monkeypatch)
    if damage=='session':config['session']='a'*32
    elif damage=='path':config['directory']+='/other'
    elif damage=='filename':config['filename']='../other.jsonl'
    elif damage=='header':config['expected_start']['settings_sha256']='0'*64
    elif damage=='timeout':config['watch']['timeout_ms']=True
    else:config['control']='EXAMPLE-not-an-approved-controller'
    with pytest.raises(ValueError):consumer.startup_exit_collection_contract(config,receipt)


def test_original_parser_failure_retains_raw_pin_without_reporting_parsed_steps(tmp_path,monkeypatch):
    config,receipt,env,raw=example(tmp_path,monkeypatch)
    damaged=raw[:-1];p=env['packet'];p.update(recording_base64=base64.b64encode(damaged).decode(),
        recording_bytes=len(damaged),recording_sha256=sha256_hex(damaged))
    p['file_identity_after'][5]=len(damaged)
    result=consumer.project_startup_exit(env,config=config,receipt=receipt)
    assert not result['collection_usable'] and result['facts']['historical_recording_summary'] is None
    assert not result['observations']['activation_steps']['collected']
    assert result['facts']['original_recording_sha256']==sha256_hex(damaged)


def test_old_default_startup_receipt_prepares_without_changing_assets():
    _,_,watch=world_process();identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**watch['expected']}
    _,_,receipt=initialization.prepare_initialization_session('0.5.22')
    config=consumer.prepare_startup_exit_collection(identity,receipt,**{k:watch[k] for k in
        ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')})
    assert config['expected_start']['schema']=='guard-sglang-native-initialization-events/1'
    assert consumer.startup_exit_collection_contract(config,receipt)['failure_or_termination_control_provided'] is False


def test_producer_reported_generation_mismatch_keeps_only_unqualified_diagnostic(tmp_path,monkeypatch):
    config,receipt,env,_=example(tmp_path,monkeypatch);p=env['packet']
    p['actor_before']['context']['start_ticks']+=1
    p['gaps']=['source_actor_identity_unverified'];p['last_stage']='actor_before_open'
    p['actor_after_open']=None;p['watch_packet']=None
    for key in ('prefix_sha256','prefix_bytes','prefix_read_finished_ns','recording_sha256','recording_bytes','recording_base64',
            'read_started_ns','read_finished_ns','directory_identity_before','directory_identity_after','file_identity_before','file_identity_after'):
        p[key]=None
    result=consumer.project_startup_exit(env,config=config,receipt=receipt)
    assert not result['collection_usable'] and result['facts']['historical_recording_summary'] is None
    assert 'historical_actor_before_exit_unverified' in result['collection_gaps']
    assert not result['observations']['activation_steps']['collected']


def test_unobserved_exit_keeps_original_bytes_and_end_gap_without_qualification(tmp_path,monkeypatch):
    config,receipt,env,raw=example(tmp_path,monkeypatch);p=env['packet'];watch=p['watch_packet']
    watch.update(pidfd_readable_observed=False,exit_between_monotonic_ns=None)
    p['gaps']=['source_actor_exit_unobserved']
    result=consumer.project_startup_exit(env,config=config,receipt=receipt)
    assert not result['collection_usable'] and result['facts']['historical_recording_summary']
    assert result['facts']['original_recording_sha256']==sha256_hex(raw)
    assert 'recording_end_unobserved' in result['facts']['original_gaps']
    assert not result['observations']['activation_scope_complete']['value']


def test_every_pre_watch_prefix_event_must_precede_actual_prefix_read(tmp_path,monkeypatch):
    config,receipt,env,raw=example(tmp_path,monkeypatch);p=env['packet']
    p['prefix_bytes']=len(raw);p['prefix_sha256']=sha256_hex(raw);p['file_identity_before'][5]=len(raw)
    result=consumer.project_startup_exit(env,config=config,receipt=receipt)
    assert not result['collection_usable'] and result['facts']['historical_recording_summary']
    assert 'historical_prefix_event_after_capture_cutoff' in result['collection_gaps']


def test_old_source_output_requires_its_exact_archived_recipe(tmp_path,monkeypatch):
    config,receipt,env,_=example(tmp_path,monkeypatch)
    env['packet']['schema']='guard-sglang-startup-exit-recording/1'
    with pytest.raises(ValueError,match='PACKET_UNVERIFIED'):consumer.project_startup_exit(env,config=config,receipt=receipt)
