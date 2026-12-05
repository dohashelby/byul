"""Owned source fixtures only; no SGLang import, process signal or GPU call."""
from copy import deepcopy
import hashlib
import importlib.machinery
import json
import os
from pathlib import Path
import sys
import time
import types
import gc
import weakref
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import initialization as prep,initialization_recording as parser
from guard_sglang.native_b import startup_cause_sensor as sensor,startup_cause as review,collection,supply
from test_native_b_initialization import CONTEXT
from test_native_b_live import ENV


def produce(tmp_path,monkeypatch,version='0.5.23',kind='caught',repeats=1,record_error=False):
    assets,private,receipt=prep.prepare_initialization_session(version,cause_identity=True)
    legacy_path=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_cause_base');base.__file__=str(legacy_path)
    exec(compile(assets['guard_lifecycle_base.py'],str(legacy_path),'exec',dont_inherit=True,optimize=0),vars(base))
    helper=types.ModuleType('_EXAMPLE_cause_helper');helper.__file__=str(tmp_path/'helper.py')
    exec(compile(assets['guard_request_identity_sensor.py'],helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    def dependency(path,expected):
        raw=Path(path).read_bytes();assert sha256_hex(raw)==expected;return raw
    helper._dependency=dependency
    profile=prep.cause_source_profile(version)
    module=types.ModuleType('_EXAMPLE_cause_sensor');module.__file__='guard_initialization_cause_sensor.py'
    exec(compile(assets['guard_initialization_cause_sensor.py'],module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
    module.LEGACY_SOURCE=assets['guard_initialization_sensor.py']
    key=bytes.fromhex(json.loads(private['startup-cause-key.json'])['key_hex'])
    base=module.configure(base,profile,helper,key)
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[]
    class Sink:
        def write(self,event,payload):events.append((event,payload,time.monotonic_ns()))
    observer._writer=lambda:Sink()
    if record_error:
        original_record=observer.record
        def failing_record(event,payload):
            if event in ('SG_INIT_CAUSE','SG_INIT_PROCESS_END'):raise ValueError('EXAMPLE observer-only error')
            return original_record(event,payload)
        observer.record=failing_record
    def load(name,raw,**scope):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=sha256_hex(raw);profile['sources'][name.replace('.','/')+'.py']={'size':len(raw),'sha256':sha256_hex(raw)}
        loaded=types.ModuleType(name);vars(loaded).update(scope)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(loaded)
        return loaded
    class OwnedError(ValueError):pass
    handled=OwnedError('EXAMPLE-sensitive-error-not-retained');formatter_error=RuntimeError('EXAMPLE-formatter-error-not-retained')
    value='EXAMPLE-sensitive-trace-not-retained' if kind!='oversize' else 'X'*65537
    utility=load('sglang.utils',b'def get_exception_traceback():\n    if FAIL:raise ERROR\n    return VALUE\n',
        VALUE=value,FAIL=kind=='formatter-raise',ERROR=formatter_error)
    model=load('sglang.srt.model_executor.model_runner',b'class ModelRunner:\n    def load_model(self):\n        raise ERROR\n',ERROR=handled)
    raw=b'''class Scheduler:
    def init_tp_model_worker(self):return ModelRunner().load_model()
    def init_model_worker(self):return self.init_tp_model_worker()
    def init_all_attention_backends(self):pass
    def init_all_cuda_graphs(self):pass
    def get_init_info(self):return {'status':'ready'}
def run_scheduler_process(server_args,port_args,gpu_id,tp_rank,pp_rank,dp_rank):
    if NORMAL:return RESULT
    for _ in range(REPEATS):
        try:Scheduler().init_model_worker()
        except Exception:
            message=get_exception_traceback()
            MESSAGES.append('Scheduler hit an exception: '+message)
    return RESULT
'''
    messages=[];sentinel=object()
    scheduler=load(sensor.SCHEDULER,raw,ModelRunner=model.ModelRunner,get_exception_traceback=utility.get_exception_traceback,
        NORMAL=kind=='normal',RESULT=sentinel,MESSAGES=messages,REPEATS=repeats)
    before_profile=sys.getprofile()
    if kind=='formatter-raise':
        with pytest.raises(RuntimeError) as caught:scheduler.run_scheduler_process(None,None,0,0,0,None)
        assert caught.value is formatter_error
    else:assert scheduler.run_scheduler_process(None,None,0,0,0,None) is sentinel
    assert sys.getprofile() is before_profile
    model.__dict__.pop('ERROR')
    utility._example_handled_weakref=weakref.ref(handled)
    # These are owned fixture sources, not a qualification of real tag bytes.
    monkeypatch.setattr(prep,'cause_source_profile',lambda version:deepcopy(profile))
    header={'schema':sensor.SCHEMA,'profile':receipt['profile'],'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['initialization-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_initialization_cause_sensor.py']['sha256'],
        'context':CONTEXT,'producer_authenticated':False}
    raw=b'';previous='0'*64;start=events[0][2]-1 if events else time.monotonic_ns()
    frames=[('START',header,start),*events,('END',{'reason':'SEALED'},time.monotonic_ns())]
    for seq,(event,payload,stamp) in enumerate(frames):
        line=canonical_json({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous})+b'\n'
        raw+=line;previous=sha256_hex(line)
    _,summary=parser.parse_recording(raw,receipt);summary['physical_process_binding_verified']=True
    capture={'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'receipt_sha256':sha256_hex(canonical_json(receipt)),'source_assessments':[{'engine_version':version}]*2,
        'collection_usable':True,'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'projection':{'component':'stages','session':receipt['session'],'current_target_and_assets_verified':True,
            'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':sha256_hex(raw)}],'gaps':summary['gaps']}}
    return receipt,private,capture,raw,messages,module,utility,events


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_caught_error_and_function_return_have_distinct_meanings(tmp_path,monkeypatch,version):
    receipt,private,capture,raw,messages,_,_,_=produce(tmp_path,monkeypatch,version)
    value=review.review_startup_cause(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
    cause,=value['caught_exception_formatting'];ending,=value['source_process_function_exits']
    assert cause['unique_enclosing_stage_raise_fingerprint_correspondence']
    assert cause['exception_present'] and cause['formatter_result_available'] and cause['source_pair_verified']
    assert ending['observed_return_meaning']=='returned_after_caught_exception_formatting'
    assert not ending['normal_exit_verified'] and not ending['process_termination_verified']
    assert not value['actual_engine_log_same_cause_verified'] and not value['whole_scope_complete']
    assert messages and b'EXAMPLE-sensitive' not in raw and 'EXAMPLE-sensitive' not in repr(value)
    assert json.loads(json.dumps(value))==value


@pytest.mark.parametrize('kind',['normal','formatter-raise','oversize'])
def test_normal_or_unavailable_formatter_never_becomes_successful_process_exit(tmp_path,monkeypatch,kind):
    receipt,_,capture,raw,_,_,_,_=produce(tmp_path,monkeypatch,kind=kind)
    value=review.review_startup_cause(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
    ending,=value['source_process_function_exits']
    assert not ending['normal_exit_verified'] and not value['process_termination_cause_verified']
    if kind=='normal':assert ending['cause_calls']==0 and ending['observed_return_meaning']=='returned_without_observed_caught_exception'
    elif kind=='formatter-raise':assert ending['phase']=='RAISE' and not value['caught_exception_formatting'][0]['formatter_result_available']
    else:assert not value['caught_exception_formatting'][0]['formatter_result_available'] and b'X'*100 not in raw


def test_fixed_detail_bound_keeps_totals_and_unseen_causes_missing(tmp_path,monkeypatch):
    receipt,_,capture,_,_,_,_,_=produce(tmp_path,monkeypatch,repeats=17)
    summary=capture['projection']['recordings'][0]['summary'];end,=summary['startup_process_ends']
    assert end['cause_calls']==17 and end['detail_calls']==16 and end['omitted_calls']==1
    assert len(summary['startup_cause_calls'])==16 and 'startup_cause_detail_omitted' in summary['gaps']


def test_exact_message_hmac_is_separate_from_independent_log_actor_and_emission_time(tmp_path,monkeypatch):
    receipt,private,capture,_,messages,_,_,_=produce(tmp_path,monkeypatch)
    cause=capture['projection']['recordings'][0]['summary']['startup_cause_calls'][0]
    row={'context':CONTEXT,'message_bytes':messages[0].encode(),'origin_raw_sha256':'d'*64,'record_index':0,
        'observed_started_ns':cause['finished_ns'],'observed_finished_ns':cause['finished_ns']+1}
    value=review.review_startup_cause(capture,receipt,environment_ref=ENV,target_sha256='b'*64,messages=[row],
        private_key_raw=private['startup-cause-key.json'])
    link,=value['formatted_message_correspondences'];assert link['unique_source_formatted_message_correspondence']
    assert not link['raw_log_actor_and_sink_provenance_authenticated'] and link['read_interval_is_not_emission_time']
    assert 'EXAMPLE-sensitive' not in repr(value) and 'key_hex' not in repr(value)


@pytest.mark.parametrize('damage',['key','target','session','receipt','physical','message-context','message-content','duplicate-message'])
def test_missing_or_cross_bound_evidence_does_not_create_a_same_cause_log(tmp_path,monkeypatch,damage):
    receipt,private,capture,_,messages,_,_,_=produce(tmp_path,monkeypatch)
    kwargs=dict(environment_ref=ENV,target_sha256='b'*64)
    if damage=='target':capture['target_sha256']='a'*64
    elif damage=='session':capture['projection']['session']='0'*32
    elif damage=='receipt':capture['receipt_sha256']='0'*64
    elif damage=='physical':capture['projection']['recordings'][0]['summary']['physical_process_binding_verified']=False
    else:
        row={'context':dict(CONTEXT),'message_bytes':messages[0].encode(),'origin_raw_sha256':'d'*64,'record_index':0,
            'observed_started_ns':time.monotonic_ns(),'observed_finished_ns':time.monotonic_ns()}
        if damage=='message-context':row['context']['pid']+=1
        elif damage=='message-content':row['message_bytes']=b'EXAMPLE other message'
        kwargs.update(messages=[row,row] if damage=='duplicate-message' else [row],
            private_key_raw=b'{}' if damage=='key' else private['startup-cause-key.json'])
    if damage in ('key','target','session','receipt','duplicate-message'):
        with pytest.raises(ValueError):review.review_startup_cause(capture,receipt,**kwargs)
    else:
        result=review.review_startup_cause(capture,receipt,**kwargs)
        assert not any(link['unique_source_formatted_message_correspondence'] for link in result['formatted_message_correspondences'])
        assert not result['actual_engine_log_same_cause_verified']


def test_opt_in_asset_receipt_bootstrap_and_existing_activation_list_contract():
    assets,private,receipt=prep.prepare_initialization_session('0.5.23',cause_identity=True)
    assert prep.validate_initialization_receipt(receipt)==assets
    contract=prep.startup_cause_bootstrap_contract(receipt)
    assert receipt['private_files']['startup-cause-key.json']['sha256'] in contract['source']
    assert json.loads(private['startup-cause-key.json'])['key_hex'] not in contract['source']
    assert assets['guard_startup_cause_bootstrap.py']==contract['source'].encode()
    assert 'sglang/utils.py' in collection._selection(receipt)[4]
    plain,empty,old=prep.prepare_initialization_session('0.5.23')
    assert empty=={} and old['schema']=='guard-sglang-passive-startup-session/1'
    assert 'guard_initialization_cause_sensor.py' not in plain and 'sglang/utils.py' not in collection._selection(old)[4]
    with pytest.raises(ValueError):prep.startup_cause_bootstrap_contract(old)


def test_cause_evidence_uses_original_activation_list_fields_and_preserves_missing(tmp_path,monkeypatch):
    receipt,_,capture,_,_,_,_,_=produce(tmp_path,monkeypatch)
    value=review.startup_cause_evidence_inputs(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
    assert type(value['observations']['activation_steps']['value']) is list
    assert value['observations']['activation_steps']['collected']
    assert not value['observations']['activation_scope_complete']['value']
    assert value['observations']['activation_violations']=={'value':None,'collected':False}


def test_original_foreign_profile_callback_and_exception_lifetime_are_preserved(tmp_path,monkeypatch):
    def existing_callback(frame,event,arg):return None
    previous=sys.getprofile();sys.setprofile(existing_callback)
    try:
        _,_,_,_,_,module,utility,_=produce(tmp_path,monkeypatch)
        assert sys.getprofile() is existing_callback
    finally:sys.setprofile(previous)
    gc.collect()
    assert utility._example_handled_weakref() is None
    assert module._ENTRY.get() is None


def test_formatter_outside_original_source_caller_cannot_create_a_cause_record(tmp_path,monkeypatch):
    _,_,_,_,_,_,utility,events=produce(tmp_path,monkeypatch)
    before=len(events);returned=utility.get_exception_traceback()
    assert returned=='EXAMPLE-sensitive-trace-not-retained' and len(events)==before


@pytest.mark.parametrize('damage',['phase','private-key','counter','process-end-success','v1-relabel'])
def test_changed_event_or_receipt_cannot_promote_source_cause_or_native_exit(tmp_path,monkeypatch,damage):
    receipt,_,_,raw,_,_,_,_=produce(tmp_path,monkeypatch)
    rows=[json.loads(line) for line in raw.splitlines()]
    cause=next(row for row in rows if row['event']=='SG_INIT_CAUSE' and row['payload']['phase']=='RETURN')
    ending=next(row for row in rows if row['event']=='SG_INIT_PROCESS_END')
    if damage=='phase':cause['payload']['phase']=[]
    elif damage=='private-key':cause['payload']['cause_key_sha256']='0'*64
    elif damage=='counter':ending['payload']['cause_calls']+=1
    elif damage=='process-end-success':ending['payload']['normal_exit_verified']=True
    else:
        _,_,old=prep.prepare_initialization_session(receipt['version'])
        with pytest.raises(ValueError):parser.parse_recording(raw,old)
        return
    previous='0'*64;wire=b''
    for row in rows:
        row['previous_sha256']=previous;line=canonical_json(row)+b'\n';wire+=line;previous=sha256_hex(line)
    with pytest.raises(ValueError):parser.parse_recording(wire,receipt)


def test_preloaded_sglang_utils_is_a_real_install_boundary(monkeypatch):
    monkeypatch.setitem(sys.modules,'sglang.utils',types.ModuleType('sglang.utils'))
    assert sensor.install(expected_key_sha256='a'*64,allow_sealed=True) is False
    assert sensor.INSTALL_STATUS=={'stage':'preengine_source','installed':False}


def test_install_failure_stage_does_not_expose_underlying_error_text(monkeypatch):
    monkeypatch.setattr(sensor,'legacy_namespace',lambda:types.SimpleNamespace(HELPER_SHA256='a'*64))
    def unavailable(*args,**kwargs):raise ValueError('EXAMPLE-private-error-not-retained')
    monkeypatch.setattr(sensor,'_read',unavailable)
    assert sensor.install(expected_key_sha256='a'*64,allow_sealed=True) is False
    assert sensor.INSTALL_STATUS=={'stage':'helper_source','installed':False}
    assert 'EXAMPLE-private' not in repr(sensor.INSTALL_STATUS)


def test_observer_record_error_never_replaces_original_return_or_formatter_exception(tmp_path,monkeypatch):
    receipt,_,capture,_,messages,_,_,_=produce(tmp_path,monkeypatch,record_error=True)
    assert messages
    value=review.review_startup_cause(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
    assert not value['caught_exception_formatting'] and not value['source_process_function_exits']
    assert 'source_process_function_exit_unobserved' in value['missing']
    other=tmp_path/'second';other.mkdir()
    produce(other,monkeypatch,kind='formatter-raise',record_error=True)  # Helper checks original exception identity.


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_opt_in_recording_reaches_existing_sealed_source_asset_and_transport_gates(tmp_path,monkeypatch,version):
    from guard_sglang.native_b import live
    from test_native_b_collection import template,packet
    from test_native_b_live import asset_template
    receipt,_,_,raw,_,_,_,_=produce(tmp_path,monkeypatch,version)
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    profile=recipe['source_inventory']['source_profile']
    source={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
        'sources':[{'path':path,'size':meta['size'],'sha256':meta['sha256'],'status':'READ'} for path,meta in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    assets={'schema':live.ASSET_SCHEMA,'assets':{name:{**meta,'mount_readonly':True}
        for name,meta in recipe['expected']['expected_assets'].items()},'mountinfo_sha256':'d'*64,'producer_authenticated':False}
    framed=packet(receipt,raw);framed.update(started_ns=time.monotonic_ns(),finished_ns=time.monotonic_ns()+1)
    envelope={'schema':'guard-sglang-live-native-envelope/1','environment_ref':ENV,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':deepcopy(source),'source_after':deepcopy(source),'assets_before':deepcopy(assets),'assets_after':deepcopy(assets),
        'packet':framed,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    bound=recipe['project'](envelope);assert bound['collection_usable'] and bound['projection']['all_current_process_contexts_verified']
    value=review.startup_cause_evidence_inputs(bound,receipt,environment_ref=ENV,target_sha256='b'*64)
    assert value['observations']['activation_steps']['collected']
    envelope['transport_report']['cleanup_errors']=['EXAMPLE-not-retained']
    unqualified=recipe['project'](envelope);assert not unqualified['collection_usable']
    with pytest.raises(ValueError):review.review_startup_cause(unqualified,receipt,environment_ref=ENV,target_sha256='b'*64)


@pytest.mark.parametrize('damage',[None,'end-after-exit','attempt'])
def test_process_exit_clock_order_is_separate_from_cause_and_native_return(tmp_path,monkeypatch,damage):
    from test_native_b_process import world_process
    receipt,_,capture,_,_,_,_,_=produce(tmp_path,monkeypatch)
    end=capture['projection']['recordings'][0]['summary']['startup_process_ends'][0]['event_ns']
    recipe,envelope,_=world_process();envelope['packet'].update(watch_started_ns=end-1000,watch_finished_ns=end+1000,
        exit_between_monotonic_ns=[end+1,end+2] if damage!='end-after-exit' else [end-2,end-1])
    result=recipe['project'](envelope)
    kwargs=dict(environment_ref=ENV,target_sha256='b'*64,process_result=result,
        capture_attempt_sha256='0'*64 if damage=='attempt' else 'd'*64)
    if damage=='attempt':
        with pytest.raises(ValueError,match='PROCESS_ATTEMPT_UNVERIFIED'):review.review_startup_cause(capture,receipt,**kwargs)
    else:
        value=review.review_startup_cause(capture,receipt,**kwargs);ordered,=value['function_exit_to_independent_process_exit']
        assert ordered['not_after_exit_upper_bound']==(damage is None)
        assert not ordered['exit_cause_verified'] and not value['process_termination_cause_verified']
        if damage:assert 'startup_function_exit_after_pidfd_exit_upper_bound' in value['missing']
