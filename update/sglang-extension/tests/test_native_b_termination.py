"""Owned exact-code fixtures; no engine imports, shutdown or GPU calls."""
from copy import deepcopy
import base64
import gc
import hashlib
import importlib.machinery
import json
import stat
from itertools import count
import types
import weakref
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import termination as prep,termination_sensor as sensor,termination_recording as parser
from guard_sglang.native_b import supply,graph_sensor,collection,inventory
from guard_sglang.native_b import termination_analysis
from test_native_b_initialization import CONTEXT
from test_native_b_collection import template
from test_native_b_live import ENV


def produce(tmp_path,monkeypatch,version='0.5.23',*,fail=False,foreign=False,dict_property=False,record_error=False,mutate=False):
    tmp_path.mkdir(parents=True,exist_ok=True)
    assets,_,receipt=prep.prepare_termination_session(version)
    base=types.ModuleType('_owned_term_base');base.__file__=str(tmp_path/'base.py')
    (tmp_path/'base.py').write_bytes(assets['guard_lifecycle_base.py'])
    exec(compile(assets['guard_lifecycle_base.py'],base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    release=prep.release(version);events=[];reads=[];sentinel=object();error=RuntimeError('EXAMPLE private error not recorded')
    scheduler_source=b'''class Scheduler:
    def __init__(self):self.gracefully_exit=False
    def handle_shutdown(self,recv_req):self.gracefully_exit=True;return RESULT
    def release_host_resources(self):
        if FAIL:raise ERROR
        return RESULT
'''
    property_reads=[]
    if dict_property:scheduler_source+=b'    __dict__=property(TRIPWIRE)\n'
    if foreign=='clone':scheduler_source+=b'Scheduler.handle_shutdown=CLONE(Scheduler.handle_shutdown)\n'
    elif foreign:scheduler_source+=b'Scheduler.handle_shutdown=FOREIGN\n'
    fixture_sources={sensor.IO:b'class ShutdownReq:pass\nclass OtherReq:pass\n',sensor.SCHEDULER:scheduler_source,
        sensor.TOKENIZER:b'''ShutdownReq=EXPORTED
class TokenizerManager:
    def _dispatch_to_scheduler(self,obj):return RESULT
''',sensor.ENGINE:b'''class Engine:
    def __init__(self):self._attached=True
    def shutdown(self):return RESULT
'''}
    for name,raw in fixture_sources.items():
        (tmp_path/(name.rsplit('.',1)[-1]+'.py')).write_bytes(raw)
        release['sources'][name.replace('.','/')+'.py']={'size':len(raw),'sha256':sha256_hex(raw)}
    # Only POSIX file permissions are simulated in this portable fixture.
    # Actual source bytes and code comparisons execute; installed I/O helpers
    # and native read permissions are not qualified by this test.
    def read_file(path,budget,limit):
        raw=__import__('pathlib').Path(path).read_bytes();reads.append(path)
        return raw,{'bytes':len(raw),'sha256':sha256_hex(raw),'group_or_other_writable':False}
    def dependency_bytes(path,pin):
        raw=__import__('pathlib').Path(path).read_bytes();assert sha256_hex(raw)==pin;return raw
    fields=types.SimpleNamespace(_artifact=dependency_bytes,_fields=graph_sensor._fields)
    configured=sensor.configure(base,release,fields_reader=fields,file_reader=types.SimpleNamespace(read_file=read_file))
    observer=configured.Observer({'session':receipt['session']},'a'*64)
    # The fixture leaves room for modeled observer actions between records.
    fixture_clock=count(start=10000,step=100)
    observer.emit=lambda event,payload:events.append((event,deepcopy(payload),next(fixture_clock)))
    if record_error:
        original_emit=observer.emit
        def observing_error(event,payload):
            if event=='TERM_CALL':raise ValueError('EXAMPLE observation error')
            return original_emit(event,payload)
        observer.emit=observing_error
    def load(name,raw,**scope):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');assert path.read_bytes()==raw
        module=types.ModuleType(name);vars(module).update(scope)
        configured.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
        return module
    io=load(sensor.IO,fixture_sources[sensor.IO])
    foreign_callable=lambda *args,**kwargs:sentinel
    scheduler=load(sensor.SCHEDULER,scheduler_source,RESULT=sentinel,FAIL=fail,ERROR=error,FOREIGN=foreign_callable,
        TRIPWIRE=lambda self:property_reads.append(True),CLONE=lambda function:types.FunctionType(function.__code__,dict(function.__globals__)))
    if foreign=='clone':foreign_callable=scheduler.Scheduler.handle_shutdown
    if mutate:
        def changed(self,recv_req):self.gracefully_exit=True;return RESULT
        scheduler.Scheduler.handle_shutdown.__wrapped__.__code__=changed.__code__
    tokenizer=load(sensor.TOKENIZER,fixture_sources[sensor.TOKENIZER],EXPORTED=io.ShutdownReq,RESULT=sentinel)
    engine=load(sensor.ENGINE,fixture_sources[sensor.ENGINE],RESULT=sentinel)
    manager=tokenizer.TokenizerManager();selected=io.ShutdownReq();ref=weakref.ref(selected)
    assert manager._dispatch_to_scheduler(io.OtherReq()) is sentinel
    assert manager._dispatch_to_scheduler(selected) is sentinel
    del selected;gc.collect();assert ref() is None
    worker=scheduler.Scheduler()
    assert worker.handle_shutdown(object()) is sentinel
    if fail:
        with pytest.raises(RuntimeError) as caught:worker.release_host_resources()
        assert caught.value is error
    else:assert worker.release_host_resources() is sentinel
    assert engine.Engine().shutdown() is sentinel
    monkeypatch.setattr(prep,'release',lambda version:deepcopy(release))
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':release['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['termination-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_termination_sensor.py']['sha256'],'context':CONTEXT,'producer_authenticated':False}
    start=events[0][2]-1 if events else next(fixture_clock)
    raw=b'';previous='0'*64
    for seq,(event,payload,stamp) in enumerate([('START',header,start),*events,('END',{'reason':'SEALED'},next(fixture_clock))]):
        line=parser.canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous});raw+=line;previous=sha256_hex(line)
    return receipt,raw,events,reads,property_reads,scheduler,foreign_callable


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_wrapper_facts_reach_typed_parser_without_promoting_flag_or_source_return(tmp_path,monkeypatch,version):
    receipt,raw,_,reads,_,_,_=produce(tmp_path,monkeypatch,version)
    _,summary=parser.parse_recording(raw,receipt)
    assert not summary['gaps'] and len(summary['calls'])==4
    shutdown=next(c for c in summary['calls'] if c['point']=='Scheduler.handle_shutdown')
    assert shutdown['state_before']['gracefully_exit'] is False and shutdown['state_after']['gracefully_exit'] is True
    assert all(c['source_pair_verified'] for c in summary['calls'])
    assert len(reads)==3 # one compilation per module, not per method/request
    assert not summary['physical_process_binding_verified'] and not summary['process_exit_verified']
    assert not summary['gpu_release_verified'] and not summary['host_release_effect_verified']
    assert b'EXAMPLE private error' not in raw and not summary['whole_scope_complete']


def test_foreign_callback_is_preserved_and_other_modules_keep_independent_source_facts(tmp_path,monkeypatch):
    receipt,raw,_,_,_,scheduler,foreign=produce(tmp_path,monkeypatch,foreign=True)
    _,summary=parser.parse_recording(raw,receipt)
    assert scheduler.Scheduler.handle_shutdown is foreign
    assert 'termination_observer_installation_failed' in summary['gaps']
    assert 'termination_module_source_or_callback_rejected' in summary['gaps']
    assert len(summary['calls'])==2 and all(c['source_pair_verified'] for c in summary['calls'])


def test_matching_code_with_foreign_globals_is_not_a_qualified_vendor_callback(tmp_path,monkeypatch):
    receipt,raw,_,_,_,scheduler,foreign=produce(tmp_path,monkeypatch,foreign='clone')
    _,summary=parser.parse_recording(raw,receipt)
    assert scheduler.Scheduler.handle_shutdown is foreign
    assert 'termination_observer_installation_failed' in summary['gaps']
    assert len(summary['calls'])==2 and all(c['source_pair_verified'] for c in summary['calls'])


def test_code_changed_after_install_is_called_unchanged_but_not_recorded_as_vendor_code(tmp_path,monkeypatch):
    receipt,raw,_,_,_,_,_=produce(tmp_path,monkeypatch,mutate=True)
    _,summary=parser.parse_recording(raw,receipt)
    assert len(summary['calls'])==3 and all(c['source_pair_verified'] for c in summary['calls'])
    assert summary['code_rejections']==[{'point':'Scheduler.handle_shutdown','source_module':sensor.SCHEDULER,
        'reason':'code_object_changed_after_install'}]
    assert 'termination_callback_changed_after_install' in summary['gaps']


def test_original_exception_identity_and_observer_errors_are_preserved(tmp_path,monkeypatch):
    receipt,raw,_,_,_,_,_=produce(tmp_path,monkeypatch,fail=True)
    _,summary=parser.parse_recording(raw,receipt);raised=next(c for c in summary['calls'] if c['phase']=='RAISE')
    assert raised['exception_object_hmac_sha256'] and 'termination_source_call_raised' in summary['gaps']
    assert 'EXAMPLE private error' not in raw.decode()
    produce(tmp_path/'observation-error',monkeypatch,record_error=True)


def test_source_observer_does_not_execute_a_dict_property(tmp_path,monkeypatch):
    receipt,raw,_,_,property_reads,_,_=produce(tmp_path,monkeypatch,dict_property=True)
    _,summary=parser.parse_recording(raw,receipt)
    assert not property_reads
    shutdown=next(c for c in summary['calls'] if c['point']=='Scheduler.handle_shutdown')
    assert shutdown['state_before']['gracefully_exit'] is None and shutdown['state_after']['gracefully_exit'] is None


@pytest.mark.parametrize('damage',['session','sensor','settings','schema','effect','owner','thread','phase','private','module','end'])
def test_bad_origin_shape_or_invented_effect_rejects_without_relaxing_source_gate(tmp_path,monkeypatch,damage):
    receipt,raw,_,_,_,_,_=produce(tmp_path,monkeypatch)
    rows=[json.loads(line) for line in raw.splitlines()];call=next(r for r in rows if r['event']=='TERM_CALL')['payload']
    if damage=='session':rows[0]['payload']['session']='0'*32
    elif damage=='sensor':rows[0]['payload']['sensor_sha256']='0'*64
    elif damage=='settings':rows[0]['payload']['settings_sha256']='0'*64
    elif damage=='schema':rows[0]['payload']['schema']='EXAMPLE wrong'
    elif damage=='effect':call['process_exit_verified']=True
    elif damage=='owner':call['owner_class_qualified']=[]
    elif damage=='thread':call['thread_id']=False
    elif damage=='phase':call['phase']=[]
    elif damage=='private':call['request']='EXAMPLE forbidden payload'
    elif damage=='module':call['source_module']=[]
    else:rows[-1]['payload']['reason']=[]
    changed=b'';previous='0'*64
    for r in rows:
        r['previous_sha256']=previous;line=parser.canonical(r);changed+=line;previous=sha256_hex(line)
    with pytest.raises(ValueError):parser.parse_recording(changed,receipt)


def test_unclosed_source_call_and_original_recording_cutoff_remain_missing(tmp_path,monkeypatch):
    receipt,raw,_,_,_,_,_=produce(tmp_path,monkeypatch)
    rows=[json.loads(line) for line in raw.splitlines()];remove=next(i for i,r in enumerate(rows) if r['event']=='TERM_CALL' and r['payload']['phase']=='RETURN')
    rows.pop(remove);rows.pop();changed=b'';previous='0'*64
    for seq,r in enumerate(rows):
        r['seq']=seq;r['previous_sha256']=previous;line=parser.canonical(r);changed+=line;previous=sha256_hex(line)
    _,summary=parser.parse_recording(changed,receipt)
    assert 'termination_recording_end_unobserved' in summary['gaps'] and 'termination_call_end_unobserved' in summary['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_separate_receipt_source_inventory_and_unchanged_owned_reader_abi(tmp_path,monkeypatch,version):
    receipt,raw,_,_,_,_,_=produce(tmp_path,monkeypatch,version)
    recipe=collection.recording_capture_contract(receipt,reader_template=template())
    source=inventory.session_source_inventory_contract(receipt)
    assert recipe['component']=='termination' and len(recipe['required_installed_sources'])==4
    assert len(source['source_profile']['sources'])==4 and not receipt['reuse_or_unseal_startup_journal_permitted']
    rows,_=parser.parse_recording(raw,receipt)
    packet={'schema':'guard-sglang-termination-recording-capture/1','session':receipt['session'],
        'settings_sha256':receipt['assets']['termination-settings.json']['sha256'],'action':'read','sealed_marker_verified':True,
        'directory_identity':[1,2,1000,stat.S_IFDIR|0o700,0,1,1],'reader_context':{**CONTEXT,'pid':99,'start_ticks':2},
        'started_ns':rows[0]['monotonic_ns']-1,'finished_ns':rows[-1]['monotonic_ns']+1,'producer_authenticated':False,
        'files':[{'name':f"pid-{CONTEXT['pid']}-{CONTEXT['start_ticks']}.jsonl",'sha256':sha256_hex(raw),'bytes':len(raw),
            'identity':[1,3,1000,stat.S_IFREG|0o600,len(raw),1,1],'wire_b64':base64.b64encode(raw).decode(),
            'context_before':CONTEXT,'context_after':CONTEXT,'same_executable_before':True,'same_executable_after':True}]}
    projected=recipe['project'](packet)
    assert projected['component']=='termination' and projected['all_current_process_contexts_verified']
    assert not projected['current_target_and_assets_verified'] and not projected['whole_scope_complete']


def test_fork_callback_error_remains_an_installation_diagnostic():
    base=types.SimpleNamespace(_OBSERVER=types.SimpleNamespace(writer=None,config={},
        _writer=lambda:(_ for _ in ()).throw(ValueError('EXAMPLE private'))))
    sensor._open_fork_child_sink(base)
    assert sensor.INSTALL_STATUS=={'stage':'fork_child_sink_unverified','installed':False}


def test_fork_child_never_reopens_a_sealed_session_or_keeps_parent_journal_fd():
    # Private module with an explicit OS fixture, not a global os monkeypatch
    # and not a Linux fork/private-mode verification.
    module=types.ModuleType('_owned_fork_source_fixture');module.__file__=sensor.__file__
    exec(compile(__import__('pathlib').Path(sensor.__file__).read_bytes(),sensor.__file__,'exec'),vars(module))
    closed=[];opened=[];writer=types.SimpleNamespace(fd=17,closed=False)
    observer=types.SimpleNamespace(writer=writer,pid=99,disabled_pid=None,config={'output_dir':'/OWNED/fixture'},_writer=lambda:opened.append(True))
    module.os=types.SimpleNamespace(getpid=lambda:12,geteuid=lambda:1000,close=lambda fd:closed.append(fd),
        fstat=lambda fd:types.SimpleNamespace(st_uid=1000,st_mode=stat.S_IFDIR|0o700),stat=lambda *args,**kwargs:object())
    base=types.SimpleNamespace(_OBSERVER=observer,_open_directory=lambda path:5)
    module._open_fork_child_sink(base)
    assert not opened and set(closed)=={5,17} and writer.closed and writer.fd is None
    assert observer.disabled_pid==12 and observer.writer is None
    assert module.INSTALL_STATUS=={'stage':'fork_child_session_sealed','installed':False}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_candidate_method_and_flag_reach_original_observation_shapes_only(tmp_path,monkeypatch,version):
    receipt,raw,_,_,_,_,_=produce(tmp_path,monkeypatch,version);_,summary=parser.parse_recording(raw,receipt)
    summary['physical_process_binding_verified']=True # Declared own wire, not a live actor measurement.
    capture={'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'receipt_sha256':sha256_hex(canonical_json(receipt)),
        'source_assessments':[{'engine_version':version}]*2,'collection_usable':True,
        'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'projection':{'component':'termination','session':receipt['session'],'current_target_and_assets_verified':True,
            'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':sha256_hex(raw)}],'gaps':[]}}
    output=termination_analysis.current_termination_evidence_inputs(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
    facts=output['review']['source_method_facts']
    assert len(facts)==4 and sum(f['literal_flag_changed_false_to_true'] for f in facts)==1
    assert isinstance(output['observations']['activation_steps']['value'],list)
    assert output['observations']['activation_violations']=={'value':None,'collected':False}
    assert output['observations']['activation_scope_complete']=={'value':False,'collected':True}
    assert not output['review']['process_exit_verified'] and not output['whole_scope_complete']
    capture['projection']['all_current_process_contexts_verified']=False
    with pytest.raises(ValueError,match='CONTEXT_UNVERIFIED'):
        termination_analysis.current_termination_evidence_inputs(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
