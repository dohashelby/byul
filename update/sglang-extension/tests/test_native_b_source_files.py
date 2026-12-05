"""Own source/body/file wire fixtures; no actual engine/import/device claim."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import source_provenance as probe,supply,sensor,recording,renderer_provenance as file_reader
from guard_sglang.native_b import source_consumption,artifacts
from test_native_b_initialization import CONTEXT
from test_native_b_live import ENV
from test_native_b_artifacts import world as artifact_wire
from test_native_b_record_set import package

RAW=b'class ModelRunner:\n    def load_model(self):\n        return RESULT\n'
FILENAME='/EXAMPLE/approved/lib/model_runner.py'
IDENTITY=[1,2,0o100644,1000,1000,len(RAW),1,1,1]


def context():return {**CONTEXT,'pid':os.getpid(),'uid':os.geteuid() if hasattr(os,'geteuid') else CONTEXT['uid']}


def helper_world(filename=FILENAME):
    base=types.ModuleType('_EXAMPLE_source_digest');exec(compile(supply.lifecycle_base(),'owned-base','exec'),vars(base))
    module=types.ModuleType(sensor.MODEL_RUNNER);module.__file__=filename
    exec(compile(RAW,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(module))
    module.RESULT=object()
    reader=types.SimpleNamespace(_context=file_reader._context,_read_source=lambda path,digest:(RAW,list(IDENTITY)))
    return base,module,reader


def inspect(base,module,reader):
    return probe.inspect_selected_source_body(module.ModelRunner.load_model,module_name=sensor.MODEL_RUNNER,
        qualname='ModelRunner.load_model',expected_source_sha256=sha256_hex(RAW),code_digest=base.code_digest,
        context_reader=context,file_reader=reader,module_table={sensor.MODEL_RUNNER:module})


def test_source_and_compiled_body_use_exact_module_and_current_filename_without_invocation_or_hook_change():
    base,module,reader=helper_world();profile=sys.getprofile();result=inspect(base,module,reader)
    assert result['selected_current_body_file_correspondence'] and result['selected_path_sha256']==sha256_hex(FILENAME.encode())
    assert result['module_table_scope']=='EXAMPLE_explicit_module_table' and sys.getprofile() is profile
    assert not result['actual_body_execution_observed'] and not result['original_import_open_inode_verified']
    assert not result['dependency_closure_verified'] and not result['import_or_deployment_authorization_verified']
    assert FILENAME not in repr(result) and 'RESULT' not in repr(result)
    assert probe.valid_snapshot(result,module_name=sensor.MODEL_RUNNER,qualname='ModelRunner.load_model',
        source_sha256=sha256_hex(RAW),body_code_sha256=base.code_digest(module.ModelRunner.load_model.__code__),
        context=context(),latest_ns=time.monotonic_ns())


@pytest.mark.parametrize('damage',['globals','filename','body','raw','reader-error','context','ambiguous'])
def test_foreign_body_file_or_context_is_gap_and_no_untrusted_function_is_invoked(damage):
    base,module,reader=helper_world()
    if damage=='globals':module.ModelRunner.load_model=types.FunctionType(module.ModelRunner.load_model.__code__,dict(vars(module)))
    elif damage=='filename':module.__file__+='-different'
    elif damage=='body':module.ModelRunner.load_model.__code__=(lambda self:None).__code__
    elif damage=='raw':reader._read_source=lambda *args:(RAW+b'#changed\n',list(IDENTITY))
    elif damage=='reader-error':
        def error(*args):raise ValueError('EXAMPLE-secret-not-output')
        reader._read_source=error
    elif damage=='ambiguous':
        with pytest.raises(ValueError,match='compiled_body_ambiguous'):
            probe.compiled_body_digest(RAW+RAW,FILENAME,'ModelRunner.load_model',code_digest=base.code_digest,optimize=sys.flags.optimize)
        return
    else:
        original=reader._context;reader._context=lambda c:False
    value=inspect(base,module,reader)
    assert not value['selected_current_body_file_correspondence'] and value['gap'] and 'EXAMPLE-secret' not in repr(value)


def produce(tmp_path,monkeypatch,version,*,snapshots=True,body_receipt=True):
    assets,private,receipt=supply.prepare_supply_session(version,'supconsumption');profile=deepcopy(supply.release(version))
    profile['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']=sha256_hex(RAW)
    path=tmp_path/'lib/model_runner.py';path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(RAW)
    filename=path.as_posix();filename=filename[len(path.drive):] if path.drive else filename
    assert Path(filename).resolve()==path.resolve() # own file, current drive only
    base,module,reader=helper_world(filename);base._context=context
    helper=types.ModuleType('_EXAMPLE_source_helper');exec(compile(assets['guard_request_identity_sensor.py'],'owned-request-helper','exec'),vars(helper))
    original_probe=sensor.sglang_reuse_b_source_file_probe
    def selected(*args):
        return (lambda body:probe.inspect_selected_source_body(body,module_name=sensor.MODEL_RUNNER,qualname='ModelRunner.load_model',
            expected_source_sha256=sha256_hex(RAW),code_digest=base.code_digest,context_reader=context,file_reader=reader,
            module_table={sensor.MODEL_RUNNER:module})) if snapshots else None
    monkeypatch.setattr(sensor,'sglang_reuse_b_source_file_probe',selected)
    sensor.configure(base,profile,private['supconsumption-supply-key.json'],helper,'supconsumption')
    monkeypatch.setattr(sensor,'sglang_reuse_b_source_file_probe',original_probe)
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[]
    observer.emit=lambda event,payload:events.append((event,deepcopy(payload),time.monotonic_ns()))
    class OwnLoader:
        def get_filename(self,name):return filename
        def get_data(self,name):return RAW
        def get_code(self,name):return compile(RAW,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    base.CheckedLoader(sensor.MODEL_RUNNER,OwnLoader(),observer).exec_module(module)
    sentinel=module.RESULT;assert module.ModelRunner().load_model() is sentinel
    assert [p['phase'] for e,p,t in events if e=='SG_SUPPLY_WORKER_CONFIG']==['CALL','RETURN']
    if body_receipt:
        call=next((p,t) for e,p,t in events if e=='SG_SUPPLY_WORKER_CONFIG' and p['phase']=='CALL')
        ending=next((p,t) for e,p,t in events if e=='SG_SUPPLY_WORKER_CONFIG' and p['phase']=='RETURN')
        call[0]['python_load_body_boundary']=None
        # Own EXAMPLE wire receipt. The source wrapper actually ran the owned
        # method; CPython body-monitor/native installation is NOT claimed.
        end=ending[0]['source_body_file_after']['started_ns'] if snapshots else ending[1]
        ending[0]['python_load_body_boundary']={'schema':'guard-sglang-model-load-body-boundary/1','status':'python_body_return_observed',
            'source_sha256':sha256_hex(RAW),'body_code_sha256':ending[0]['body_code_sha256'],'source_code_match':True,
            'runtime':'cpython-3.12.14','pid':context()['pid'],'thread_id':1,'entered_ns':call[1],'returned_ns':end,
            'entry_count':1,'return_count':1,'monitor_installed':True,'monitor_released':True,'existing_profile_preserved':True,
            'python_body_return_observed':True,'actual_weight_bytes_consumed_verified':False,'approved_revision_verified':False,
            'device_execution_verified':False,'whole_check_complete':False}
    monkeypatch.setattr(recording,'release',lambda version:deepcopy(profile))
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['supconsumption-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':context(),'producer_authenticated':False,
        'supply_slot':'supconsumption','key_sha256':receipt['private_files']['supconsumption-supply-key.json']['sha256'],
        'catalog_sha256':sensor.CATALOG_SHA256}
    raw=b'';previous='0'*64
    for index,(event,payload,stamp) in enumerate([('START',header,events[0][2]-1),*events,('END',{'reason':'SEALED'},time.monotonic_ns())]):
        line=canonical_json({'seq':index,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous})+b'\n'
        assert len(line)<=16384;raw+=line;previous=sha256_hex(line)
    _,summary=recording.parse_recording(raw,receipt);summary['physical_process_binding_verified']=True
    capture={'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,'binding_sha256':'c'*64,
        'receipt_sha256':sha256_hex(canonical_json(receipt)),'source_assessments':[{'engine_version':version}]*2,'collection_usable':True,
        'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'projection':{'component':'supconsumption','session':receipt['session'],'current_target_and_assets_verified':True,
            'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':sha256_hex(raw)}],'gaps':summary['gaps']}}
    return receipt,capture,raw,filename


def file_wire(version,filename):
    c,_,packet,env=artifact_wire(version);c.update(environment_sha256=ENV['sha256'],expected_context=context())
    root=filename.removesuffix('/lib/model_runner.py');c['roots']['selected']=root
    c['artifacts'][0].update(relative='lib/model_runner.py',role='source',sha256=sha256_hex(RAW),max_bytes=len(RAW),require_executable_mapping=False)
    c['total_file_bytes']=len(RAW);packet.update(environment_sha256=ENV['sha256'],actor_before=context(),actor_after=context())
    row=packet['artifacts'][0];row.update(relative_sha256=sha256_hex(b'lib/model_runner.py'),role='source',
        executable_segments_before=0,executable_segments_after=0,mapped_through_collection=False)
    row['file'].update(identity=list(IDENTITY),bytes_hashed=len(RAW),sha256=sha256_hex(RAW),elf_magic_observed=False)
    env['stdin_sha256']=sha256_hex(artifacts.canonical(c))
    record=package(version,relative='model_runner.py',size=len(RAW),digest=sha256_hex(RAW))
    record['config']['root_path']=root
    record['config']['role_overrides']={'model_runner.py':'source'}
    return c,env,[record]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_owned_wrapper_snapshots_reach_parser_and_independent_record_file_correspondence(tmp_path,monkeypatch,version):
    receipt,capture,raw,filename=produce(tmp_path,monkeypatch,version);c,e,records=file_wire(version,filename)
    value=source_consumption.correlate_worker_body_files(capture,receipt,records,probe_envelope=e,probe_config=c,
        batch_total_file_bytes=100,collections=[],environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64)
    assert value['selected_body_files_correspond'] and value['observations'][0]['matched_actual_file_reads']
    assert not value['complete_dependency_closure_verified'] and not value['import_or_deployment_authorization_verified']
    assert not value['whole_scope_complete'] and 'RESULT' not in json.dumps(value)


@pytest.mark.parametrize('snapshots,body_receipt',[(False,True),(True,False),(False,False)])
def test_legacy_or_missing_provenance_or_actual_body_receipt_never_filled_from_file_identity(tmp_path,monkeypatch,snapshots,body_receipt):
    receipt,capture,_,filename=produce(tmp_path,monkeypatch,'0.5.23',snapshots=snapshots,body_receipt=body_receipt);c,e,records=file_wire('0.5.23',filename)
    value=source_consumption.correlate_worker_body_files(capture,receipt,records,probe_envelope=e,probe_config=c,
        batch_total_file_bytes=100,collections=[],environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64)
    assert not value['selected_body_files_correspond'] and value['missing']


def test_real_unavailable_file_reader_result_is_valid_typed_gap_on_every_host(tmp_path):
    # Windows rejects the unsupported POSIX reader; POSIX sees the deliberately
    # absent own file. Both are real reader gaps, with no test host exclusion.
    base,module,_=helper_world(str(tmp_path/'absent_source.py'));result=inspect(base,module,file_reader)
    assert result['gap']=='source_read_unverified' and not result['selected_current_body_file_correspondence']
    assert probe.valid_snapshot(result,module_name=sensor.MODEL_RUNNER,qualname='ModelRunner.load_model',
        source_sha256=sha256_hex(RAW),body_code_sha256=base.code_digest(module.ModelRunner.load_model.__code__),
        context=context(),latest_ns=time.monotonic_ns())


def test_exact_helper_binding_rejects_a_later_callback_change_without_invoking_foreign_code(tmp_path,monkeypatch):
    base,module,_=helper_world();base._context=context;calls=[]
    def dependency(path,pin):
        raw=Path(path).read_bytes();assert sha256_hex(raw)==pin;return raw
    helper=types.SimpleNamespace(_dependency=dependency)
    # Actual bootstrap execs fixed raw assets, never host cached module code.
    # CPython patch-specific pyc line tables must not be silently accepted.
    private_reader=types.ModuleType('_EXAMPLE_exact_file_reader');private_reader.__file__=file_reader.__file__
    exec(compile(Path(file_reader.__file__).read_bytes(),file_reader.__file__,'exec',dont_inherit=True,optimize=0),vars(private_reader))
    private_probe=types.ModuleType('_EXAMPLE_exact_source_probe');private_probe.__file__=probe.__file__
    exec(compile(Path(probe.__file__).read_bytes(),probe.__file__,'exec',dont_inherit=True,optimize=0),vars(private_probe))
    capability=sensor.sglang_reuse_b_source_file_probe(private_probe,private_reader,sensor.SOURCE_FILE_PROBE_SHA256,helper,base,sha256_hex(RAW))
    def foreign(*args,**kwargs):calls.append(True);return {'foreign':True}
    monkeypatch.setattr(private_reader,'_read_source',foreign)
    assert capability(module.ModelRunner.load_model) is None and not calls


@pytest.mark.parametrize('damage',['effect','extra','source','context','future','mode','body','shape'])
def test_source_file_snapshot_wire_is_not_an_extensible_authority_or_private_payload(damage,tmp_path,monkeypatch):
    receipt,_,raw,_=produce(tmp_path,monkeypatch,'0.5.23');rows=[json.loads(line) for line in raw.splitlines()]
    selected=next(row for row in rows if row['event']=='SG_SUPPLY_WORKER_CONFIG' and row['payload']['phase']=='CALL')
    snap=selected['payload']['source_body_file_before']
    if damage=='effect':snap['actual_body_execution_observed']=True
    elif damage=='extra':snap['credential']='EXAMPLE-should-reject'
    elif damage=='source':snap['source_sha256']='0'*64
    elif damage=='context':snap['context_before']['start_ticks']+=1
    elif damage=='future':snap['finished_ns']=selected['monotonic_ns']+1
    elif damage=='mode':snap['source_file_identity'][2]|=0o002
    elif damage=='body':snap['body_code_sha256']='0'*64
    else:selected['payload']['source_body_file_before']=[]
    previous='0'*64;changed=b''
    for row in rows:
        row['previous_sha256']=previous;line=canonical_json(row)+b'\n';changed+=line;previous=sha256_hex(line)
    with pytest.raises(ValueError):recording.parse_recording(changed,receipt)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',supply.SLOTS)
def test_existing_sensor_receipt_assets_stay_byte_exact_after_archival_migration(version,slot):
    old='00a021ee10242865a6f1f5905723830bebfd7cffbf2d7b9eaae2631a7f77b596'
    session='1'*32
    assets=supply._assets(version,slot,session,sensor_sha256=old)
    assert sha256_hex(assets['guard_supply_sensor.py'])==old
    assert 'guard_source_provenance.py' not in assets
    assert ('guard_renderer_provenance.py' in assets)==(slot=='supconsumption')
    metadata={slot+'-supply-key.json':{'sha256':'a'*64,'bytes':128}}
    receipt=supply._receipt(version,slot,session,assets,metadata)
    assert supply.validate_supply_receipt(receipt)==assets


def test_old_source_receipt_cannot_claim_new_provenance_event_fields(tmp_path,monkeypatch):
    receipt,_,raw,_=produce(tmp_path,monkeypatch,'0.5.23')
    old='00a021ee10242865a6f1f5905723830bebfd7cffbf2d7b9eaae2631a7f77b596'
    assets=supply._assets(receipt['version'],receipt['slot'],receipt['session'],sensor_sha256=old)
    legacy=supply._receipt(receipt['version'],receipt['slot'],receipt['session'],assets,receipt['private_files'])
    rows=[json.loads(line) for line in raw.splitlines()];rows[0]['payload']['sensor_sha256']=old
    previous='0'*64;changed=b''
    for row in rows:
        row['previous_sha256']=previous;line=canonical_json(row)+b'\n';changed+=line;previous=sha256_hex(line)
    with pytest.raises(ValueError,match='PRODUCER_UNSUPPORTED'):recording.parse_recording(changed,legacy)
