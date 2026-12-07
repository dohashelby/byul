"""Genuine immutable B31/base code on literal sources; not installed SGLang."""
import ast
from copy import deepcopy
import importlib.machinery
import json,logging,os,sys,tempfile,time,types
from pathlib import Path
import pytest
from guard.models import sha256_hex,canonical_json
from guard_sglang.native_b import initialization,supply,worker_error_log,worker_error_log_observation as logs
from guard_sglang.native_b import worker_log_session_observation as session,worker_log_entry_observation as entry
from guard_sglang.native_b import startup_exit_observation as file_helper,process_observation as process
from test_native_b_initialization import CONTEXT
from test_native_b_worker_error_log import Sink

SOURCE=b'''class Scheduler:
    def init_tp_model_worker(self):raise ValueError('OWN-caught-error')
    def init_model_worker(self):return self.init_tp_model_worker()
    def init_all_attention_backends(self):pass
    def init_all_cuda_graphs(self):pass
    def get_init_info(self):return {'status':'ready'}

def run_scheduler_process(server_args,port_args,gpu_id,tp_rank,pp_rank,dp_rank):
    try:Scheduler().init_model_worker()
    except ValueError:
        message=get_exception_traceback()
        logger.error('Scheduler hit an exception: '+message)
    if FAIL:raise SENTINEL
    return SENTINEL
'''
UTILITY=b"def get_exception_traceback():return 'OWN-private-error-text'\n"


def world(tmp_path,monkeypatch,version='0.5.23',foreign=False):
    assets,private,receipt=initialization.prepare_initialization_session(version,cause_identity=True)
    def module(name,source,filename):
        Path(filename).write_bytes(source)
        result=types.ModuleType(name);result.__file__=str(filename)
        exec(compile(source,str(filename),'exec',dont_inherit=True,optimize=0),vars(result));return result
    base=module('_guard_sglang_startup_cause_base8',assets['guard_lifecycle_base.py'],tmp_path/'base.py')
    helper=module('_OWN_entry_helper',assets['guard_request_identity_sensor.py'],tmp_path/'helper.py')
    def dependency(path,expected):
        data=Path(path).read_bytes();assert sha256_hex(data)==expected;return data
    helper._dependency=dependency
    cause_path=tmp_path/'cause.py';cause_path.write_bytes(assets['guard_initialization_cause_sensor.py'])
    cause=module('_OWN_cause',assets['guard_initialization_cause_sensor.py'],cause_path)
    cause.LEGACY_SOURCE=assets['guard_initialization_sensor.py'];key=bytes.fromhex(json.loads(private['startup-cause-key.json'])['key_hex'])
    profile=initialization.cause_source_profile(version);base=cause.configure(base,profile,helper,key)
    owner=base.Observer({'session':receipt['session']},'b'*64);events=[]
    class Journal:
        def write(self,event,payload):events.append((event,payload,time.monotonic_ns()))
    owner._writer=lambda:Journal()
    base._OBSERVER=owner;cause._BASE=base;cause._INSTALL_PID=os.getpid()
    context=process.inspect_process(os.getpid())['context'] if os.name=='posix' else {**CONTEXT,'pid':os.getpid()}
    # The legacy fixture's process metadata helper is explicit OWN input data.
    for k,v in context.items():monkeypatch.setitem(CONTEXT,k,v)
    scopes={k:sha256_hex(k.encode()) for k in logs.SCOPE[1:]}
    template=worker_error_log.prepare_worker_error_log_template(receipt,**scopes)
    def read_file(path,sizes,limit):
        data=Path(path).read_bytes();assert len(data) in sizes and len(data)<=limit
        return data,{'sha256':sha256_hex(data),'bytes':len(data),'group_or_other_writable':False}
    params={'cause_source':assets['guard_initialization_cause_sensor.py'],'legacy_source':assets['guard_initialization_sensor.py'],
        'base_source':assets['guard_lifecycle_base.py'],'template':template,'key':key,'session_module':session,
        'session_source':Path(session.__file__).read_bytes(),'observer_module':logs,'observer_source':Path(logs.__file__).read_bytes(),
        'files_module':file_helper,'files_source':Path(file_helper.__file__).read_bytes(),'read_file':read_file,
        'code_digest':base.code_digest,'context_reader':lambda:dict(context)}
    return assets,cause,base,owner,events,params


def load_source(tmp_path,monkeypatch,base,owner,name,source,**values):
    path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(source)
    base.SOURCE_SHA[name]=sha256_hex(source)
    module=types.ModuleType(name);module.__file__=str(path);vars(module).update(values)
    monkeypatch.setitem(sys.modules,name,module)
    base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),owner).exec_module(module)
    return module


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('native_raise',[False,True])
def test_source_checked_loader_installs_before_actual_entry_and_borrows_genuine_cause_owner(version,native_raise,tmp_path,monkeypatch):
    assets,cause,base,owner,events,params=world(tmp_path,monkeypatch,version)
    statuses=[];directories=[]
    with tempfile.TemporaryDirectory(prefix='owned-b67-entry-') as directory:
        def select(context):
            path=Path(directory)/('pid-'+str(context['pid'])+'-'+str(context['start_ticks']));path.mkdir(mode=0o700)
            directories.append(path);return str(path)
        addon=entry.attach_worker_log_entry(cause,base,**params,directory_for_context=select,on_session_status=statuses.append)
        original_wrap=type(owner).wrap;original_emit=type(owner).emit
        utility=load_source(tmp_path,monkeypatch,base,owner,'sglang.utils',UTILITY)
        node=next(n for n in ast.parse(SOURCE).body if isinstance(n,ast.FunctionDef) and n.name==entry.POINT)
        line=next(n.lineno for n in ast.walk(node) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
            and isinstance(n.func.value,ast.Name) and n.func.value.id=='logger')
        monkeypatch.setitem(logs.SOURCES,version,(sha256_hex(SOURCE),len(SOURCE),line))
        logger=logging.Logger(entry.MODULE,logging.ERROR);logger.propagate=False;sink=Sink();logger.addHandler(sink)
        failure=RuntimeError('OWN-native-unhandled');sentinel=failure if native_raise else object()
        native=load_source(tmp_path,monkeypatch,base,owner,entry.MODULE,SOURCE,
            get_exception_traceback=utility.get_exception_traceback,logger=logger,FAIL=native_raise,SENTINEL=sentinel)
        assert addon.status()['instrumented_module_count']==1 and not addon.status()['entry_attempts']
        before=native.run_scheduler_process;owner.instrument(native)
        assert native.run_scheduler_process is before and addon.status()['instrumented_module_count']==1
        assert (before.__module__,before.__name__,before.__qualname__)==(entry.MODULE,entry.POINT,entry.POINT)
        callbacks=list(logger.handlers);profile=sys.getprofile();trace=sys.gettrace()
        if native_raise:
            with pytest.raises(RuntimeError) as caught:native.run_scheduler_process(None,None,0,0,0,None)
            assert caught.value is failure
        else:assert native.run_scheduler_process(None,None,0,0,0,None) is sentinel
        assert sys.getprofile() is profile and sys.gettrace() is trace and logger.handlers==callbacks and not logger.filters
        assert type(owner).wrap is original_wrap and type(owner).emit is original_emit and len(sink.records)==1
        assert len(statuses)==1 and statuses[0]['entry_returned'] is (not native_raise)
        assert statuses[0]['input_sha256']==sha256_hex(logs.canonical(statuses[0]['resolved_input']))
        assert statuses[0]['directory_sha256']==sha256_hex(str(directories[0]).encode())
        if os.name=='posix':
            assert addon.status()['sessions_installed']==addon.status()['sessions_closed']==1
            assert statuses[0]['session_close']['gaps']==[]
            files=list(directories[0].iterdir());assert len(files)==2
            records=[json.loads(p.read_bytes()) for p in files if p.name.endswith('.jsonl')]
            assert len(records)==1 and records[0]['active_cause_context_verified']
            assert records[0]['source_process_operation'] and records[0]['source_cause_operation']
            assert b'OWN-private-error-text' not in b''.join(p.read_bytes() for p in files)
        else:
            assert not addon.status()['sessions_installed'] and addon.status()['last_gap']=='worker_session_install_unconfirmed'
        assert not addon.status()['whole_scope_complete']
        closed=addon.close();assert not closed['active'] and 'instrument' not in vars(owner)


@pytest.mark.parametrize('damage',['foreign-instance','shared-base','wrong-source','already-loaded'])
def test_preexisting_or_unknown_callback_is_preserved_without_installation(damage,tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch);calls=[]
    def foreign(module):calls.append(True)
    if damage=='foreign-instance':owner.instrument=foreign
    if damage=='shared-base':base.__name__='guard.adapters.vllm_lifecycle_sensor'
    if damage=='wrong-source':params['cause_source']+=b'\n'
    if damage=='already-loaded':monkeypatch.setitem(sys.modules,entry.MODULE,types.ModuleType(entry.MODULE))
    with pytest.raises(ValueError):entry.attach_worker_log_entry(cause,base,**params,
        directory_for_context=lambda ctx:'OWN-must-not-call',on_session_status=calls.append)
    assert not calls
    if damage=='foreign-instance':assert vars(owner)['instrument'] is foreign


def test_close_leaves_later_foreign_instrument_callback_unchanged(tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch);calls=[]
    addon=entry.attach_worker_log_entry(cause,base,**params,directory_for_context=lambda ctx:None,on_session_status=calls.append)
    def foreign(module):calls.append(True)
    owner.instrument=foreign;closed=addon.close()
    assert vars(owner)['instrument'] is foreign and not calls
    assert closed['last_gap']=='foreign_instrument_callback_preserved'


def test_wrong_private_key_rejected_before_instance_or_native_callback_change(tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch);params['key']=b'x'*32
    with pytest.raises(ValueError,match='KEY_UNVERIFIED'):entry.attach_worker_log_entry(cause,base,**params,
        directory_for_context=lambda ctx:None,on_session_status=lambda value:None)
    assert 'instrument' not in vars(owner)


def test_foreign_owner_subclass_cannot_borrow_a_genuine_base_identity(tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch)
    class Foreign(type(owner)):pass
    other=object.__new__(Foreign);vars(other).update(vars(owner));base._OBSERVER=other
    with pytest.raises(ValueError,match='OWNER_UNVERIFIED'):entry.attach_worker_log_entry(cause,base,**params,
        directory_for_context=lambda ctx:None,on_session_status=lambda value:None)
    assert 'instrument' not in vars(other) and 'instrument' not in vars(owner)


@pytest.mark.parametrize('damage',['directory','status'])
def test_observation_callback_failure_does_not_change_native_return(damage,tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch);calls=[]
    def unavailable(value):raise SystemExit('OWN-private-control-text-never-recorded')
    with tempfile.TemporaryDirectory(prefix='owned-b67-callback-') as directory:
        def choose(context):
            path=Path(directory)/'selected';path.mkdir(mode=0o700);return str(path)
        addon=entry.attach_worker_log_entry(cause,base,**params,
            directory_for_context=unavailable if damage=='directory' else choose,
            on_session_status=unavailable if damage=='status' else calls.append)
        utility=load_source(tmp_path,monkeypatch,base,owner,'sglang.utils',UTILITY)
        monkeypatch.setitem(logs.SOURCES,'0.5.23',(sha256_hex(SOURCE),len(SOURCE),12))
        logger=logging.Logger(entry.MODULE,logging.ERROR);logger.propagate=False;logger.addHandler(logging.NullHandler())
        sentinel=object();native=load_source(tmp_path,monkeypatch,base,owner,entry.MODULE,SOURCE,
            get_exception_traceback=utility.get_exception_traceback,logger=logger,FAIL=False,SENTINEL=sentinel)
        assert native.run_scheduler_process(None,None,0,0,0,None) is sentinel
        assert not logger.filters and 'OWN-private-control-text' not in repr(addon.status())
        assert addon.status()['last_gap']==('worker_session_install_unconfirmed' if damage=='directory' else 'worker_entry_status_export_unconfirmed')
        addon.close()


def test_recipe_reuses_existing_source_bytes_without_making_a_new_key_or_engine_import(tmp_path,monkeypatch):
    from guard_sglang.native_b import worker_log_entry
    _,_,_,_,_,params=world(tmp_path,monkeypatch);before=set(sys.modules)
    def forbidden(*a,**kw):raise AssertionError('no new session/key/receipt required for recipe')
    monkeypatch.setattr(initialization,'prepare_initialization_session',forbidden)
    recipe=worker_log_entry.worker_log_entry_contract(params['template'],directory='/OWN/precreated-worker')
    assert recipe['instance_only_not_common_class_or_registry'] and recipe['entry']=='attach_worker_log_entry'
    assert not any(n.startswith(('sglang','torch','transformers')) for n in set(sys.modules)-before)
    assert recipe['existing_dependency_sha256']['cause']==entry.CAUSE_SHA256


@pytest.mark.parametrize('damage',['directory','status'])
def test_native_exception_identity_survives_status_export_failure(damage,tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch)
    def unavailable(value):raise SystemExit('OWN-private-source-observer-failure')
    with tempfile.TemporaryDirectory(prefix='owned-b67-exception-') as directory:
        def choose(context):
            path=Path(directory)/'selected';path.mkdir(mode=0o700);return str(path)
        addon=entry.attach_worker_log_entry(cause,base,**params,
            directory_for_context=unavailable if damage=='directory' else choose,
            on_session_status=unavailable if damage=='status' else lambda value:None)
        utility=load_source(tmp_path,monkeypatch,base,owner,'sglang.utils',UTILITY)
        monkeypatch.setitem(logs.SOURCES,'0.5.23',(sha256_hex(SOURCE),len(SOURCE),12))
        logger=logging.Logger(entry.MODULE,logging.ERROR);logger.propagate=False;logger.addHandler(logging.NullHandler())
        failure=RuntimeError('OWN-original-native-exception')
        native=load_source(tmp_path,monkeypatch,base,owner,entry.MODULE,SOURCE,
            get_exception_traceback=utility.get_exception_traceback,logger=logger,FAIL=True,SENTINEL=failure)
        with pytest.raises(RuntimeError) as caught:native.run_scheduler_process(None,None,0,0,0,None)
        assert caught.value is failure and not logger.filters
        assert 'OWN-private-source-observer-failure' not in repr(addon.status())
        addon.close()


def test_unknown_native_wrapper_is_not_peeled_or_called_by_addon(tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch);calls=[]
    addon=entry.attach_worker_log_entry(cause,base,**params,directory_for_context=lambda ctx:calls.append('directory'),on_session_status=calls.append)
    path=tmp_path/'scheduler.py';path.write_bytes(SOURCE)
    native=types.ModuleType(entry.MODULE);native.__file__=str(path);exec(compile(SOURCE,str(path),'exec'),vars(native))
    def foreign(*a,**kw):calls.append('foreign')
    native.run_scheduler_process=foreign
    owner.instrument(native) # existing B31 helper behavior, not a new addon invocation
    assert not calls and addon.status()['instrumented_module_count']==0
    assert addon.status()['last_gap']=='scheduler_entry_chain_or_source_unverified'
    # The result remains the ORIGINAL B31 wrapper; no new entry wrapper or
    # unwrapping/rewriting of the foreign function is performed by this addon.
    assert native.run_scheduler_process.__globals__ is vars(cause)
    assert native.run_scheduler_process.__wrapped__ is foreign
    addon.close()


def test_later_foreign_native_binding_is_preserved_on_close(tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch);calls=[]
    addon=entry.attach_worker_log_entry(cause,base,**params,directory_for_context=lambda ctx:None,on_session_status=calls.append)
    monkeypatch.setitem(logs.SOURCES,'0.5.23',(sha256_hex(SOURCE),len(SOURCE),12))
    native=load_source(tmp_path,monkeypatch,base,owner,entry.MODULE,SOURCE)
    assert addon.status()['instrumented_module_count']==1
    def foreign(*a,**kw):calls.append(True)
    native.run_scheduler_process=foreign;result=addon.close()
    assert native.run_scheduler_process is foreign and not calls
    assert result['last_gap']=='foreign_native_callback_preserved'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_own_fork_resolves_child_generation_and_keeps_parent_entry_inactive(version,tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch,version)
    if os.name!='posix' or not callable(getattr(os,'fork',None)):
        assert params['template']['version']==version and 'instrument' not in vars(owner);return
    from guard_sglang.native_b import worker_log_session
    with tempfile.TemporaryDirectory(prefix='owned-b67-fork-') as directory:
        params['context_reader']=lambda:process.inspect_process(os.getpid())['context']
        def choose(context):
            path=Path(directory)/('pid-'+str(context['pid'])+'-'+str(context['start_ticks']));path.mkdir(mode=0o700);return str(path)
        status_path=Path(directory)/'child-status.json'
        def retain(value):
            payload=canonical_json(value);fd=os.open(status_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:assert os.write(fd,payload)==len(payload);os.fsync(fd)
            finally:os.close(fd)
        addon=entry.attach_worker_log_entry(cause,base,**params,directory_for_context=choose,on_session_status=retain)
        utility=load_source(tmp_path,monkeypatch,base,owner,'sglang.utils',UTILITY)
        monkeypatch.setitem(logs.SOURCES,version,(sha256_hex(SOURCE),len(SOURCE),12))
        logger=logging.Logger(entry.MODULE,logging.ERROR);logger.propagate=False;logger.addHandler(logging.NullHandler())
        sentinel=object();native=load_source(tmp_path,monkeypatch,base,owner,entry.MODULE,SOURCE,
            get_exception_traceback=utility.get_exception_traceback,logger=logger,FAIL=False,SENTINEL=sentinel)
        pid=os.fork()
        if pid==0:
            try:
                assert native.run_scheduler_process(None,None,0,0,0,None) is sentinel
                assert addon.status()['pid']==os.getpid() and addon.status()['sessions_closed']==1
                os._exit(0)
            except BaseException:os._exit(7)
        waited,status=os.waitpid(pid,0);assert waited==pid and os.waitstatus_to_exitcode(status)==0
        original=json.loads(status_path.read_bytes());config=original['resolved_input']
        assert config['expected_context']['pid']==pid and pid!=os.getpid() and original['session_installed']
        assert not original['session_close']['gaps'] and not addon.status()['entry_attempts']
        child_dir=Path(directory)/('pid-'+str(pid)+'-'+str(config['expected_context']['start_ticks']))
        collection_params={k:params[k] for k in ('observer_module','observer_source','files_module','files_source','code_digest','context_reader')}
        packet=session.collect_worker_log_store(config,directory=str(child_dir),**collection_params)
        recipe=worker_log_session.worker_log_session_contract(params['template'],directory=str(child_dir))
        envelope={'source_before_sha256':recipe['asset_sha256'],'source_after_sha256':recipe['asset_sha256'],
            'input_sha256':sha256_hex(canonical_json(config)),'binding_before_sha256':config['binding_sha256'],
            'binding_after_sha256':config['binding_sha256'],'packet':packet,
            'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'}
        result=worker_log_session.project_worker_log_session(envelope,config=config,directory=str(child_dir))
        assert not result['private_collection_missing'] and len(result['log_review']['records'])==1
        assert result['log_review']['records'][0]['record']['context']['pid']==pid
        assert not result['writer_current_generation_verified'] and not result['whole_check_verified']
        addon.close()
