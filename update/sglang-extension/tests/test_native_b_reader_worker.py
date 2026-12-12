"""Owned callback and typed trigger examples, never a model/native run.

Real source modules/base context are used. The positive body receipt below
is explicitly typed EXAMPLE input, not observed SGLang body execution. Any
header call uses absent native modules/package only, no virtual parser.
"""
from copy import deepcopy
import json,os,sys,threading,time,types
from pathlib import Path
from importlib.resources import files
import pytest
from guard_sglang.native_b import reader_worker as subject,reader_trials,supply,sensor
from test_native_b_reader_trials import config


def legacy_validator(tmp_path):
    sensor_path=tmp_path/'owned-selected-sensor.py'
    sensor_raw=files(subject.__package__).joinpath('assets','sglang_reader_body_validator_c1ba1192c943.py.txt').read_bytes()
    assert subject.sha(sensor_raw)==subject.SENSOR_SOURCE
    sensor_path.write_bytes(sensor_raw)
    selected=types.ModuleType('_EXAMPLE_B142_selected_sensor');selected.__file__=str(sensor_path)
    exec(compile(sensor_raw,str(sensor_path),'exec',dont_inherit=True,optimize=0),vars(selected))
    return selected


def setup(tmp_path,version='0.5.23',dependency_sink=None,header_sink=None):
    path=tmp_path/'owned-base.py';path.write_bytes(supply.lifecycle_base())
    base=types.ModuleType('_EXAMPLE_B113_base');base.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    def source(filename,expected):
        raw=Path(filename).read_bytes();assert subject.sha(raw)==expected;return raw
    selected=legacy_validator(tmp_path)
    original=[];header=[];cfg=config(version)
    callback=subject.create_worker_header_sink(cfg,dependency_config_sha256='f'*64,
        expected_model_source_sha256='1'*64,reader_module=reader_trials,sensor_module=selected,
        context_reader=base._context,read_source=source,code_digest=base.code_digest,
        dependency_sink=original.append if dependency_sink is None else dependency_sink,
        header_sink=header.append if header_sink is None else header_sink)
    return callback,base,cfg,original,header,source


def typed_export(base):
    if sys.platform=='linux':context=base._context()
    else:
        # Typed EXAMPLE context lets the real unsupported base reader be
        # reached; it never supplies a fake supported native process.
        context={'pid':os.getpid(),'start_ticks':1,'uid':0,'boot_sha256':'a'*64,
            'pid_namespace':1,'time_namespace':2,'time_offsets_sha256':'b'*64}
    now=time.monotonic_ns();thread=threading.get_ident()
    boundary={'schema':'guard-sglang-model-load-body-boundary/1','status':'python_body_return_observed',
        'source_sha256':'1'*64,'body_code_sha256':'2'*64,'source_code_match':True,
        'runtime':f'cpython-{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}',
        'pid':os.getpid(),'thread_id':thread,'entered_ns':now-100,'returned_ns':now-50,
        'entry_count':1,'return_count':1,'monitor_installed':True,'monitor_released':True,
        'existing_profile_preserved':True,'python_body_return_observed':True,
        'actual_weight_bytes_consumed_verified':False,'approved_revision_verified':False,
        'device_execution_verified':False,'whole_check_complete':False}
    return {'schema':'guard-sglang-worker-dependency-export/1','input_sha256':'f'*64,'collector_thread_id':thread,
        'trigger':{'point':'ModelRunner.load_model','source_module':subject.MODEL_RUNNER,'operation':1,
            'source_sha256':'1'*64,'body_code_sha256':'2'*64,'source_context':context,'python_load_body_boundary':boundary},
        'packet':{'module_table_scope':'current_worker_sys_modules','context_before':context,'context_after':deepcopy(context),
            'started_ns':now-40,'finished_ns':now-10}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_one_shot_actual_missing_package_call_or_real_platform_context_failure_preserves_original_sink(version,tmp_path):
    fn,base,cfg,original,header,_=setup(tmp_path,version)
    raw=subject.canonical(typed_export(base))+b'\n'
    profile=sys.getprofile();assert fn(raw) is None and fn(raw) is None
    assert original==[raw,raw] and sys.getprofile() is profile
    status=fn.reader_trial_status;assert status['attempted']
    if sys.platform=='linux':
        # No package/module is imported or substituted by this factory.
        assert status['header_called'] and status['header_exported'] and len(header)==1
        record=json.loads(header[0]);assert record['header_config_sha256']==subject.sha(subject.canonical(cfg))
        assert record['dependency_export_sha256']==subject.sha(raw)
        assert record['packet']['cases']==[] and record['packet']['gap'] in (
            'NATIVE_PACKAGE_VERSION_UNVERIFIED','NATIVE_MODULE_UNAVAILABLE')
        assert not record['same_sealed_worker_operation_verified'] and not record['whole_check_verified']
    else:assert not status['header_called'] and not header and status['gap'] and status['stage']=='body_and_actor'


@pytest.mark.parametrize('value',[None,0,False,[],{}])
def test_non_byte_original_keeps_original_sink_return_without_new_exception(value,tmp_path):
    sentinel=object();seen=[]
    def original(raw):seen.append(raw);return sentinel
    fn,_,_,_,header,_=setup(tmp_path,dependency_sink=original)
    assert fn(value) is sentinel and seen==[value] and not header
    assert fn.reader_trial_status['gap']=='original_dependency_export_type_unverified'


def test_original_dependency_sink_exception_object_and_no_header_are_preserved(tmp_path):
    error=RuntimeError('EXAMPLE-private-original-sink-error')
    def original(raw):raise error
    fn,_,_,_,header,_=setup(tmp_path,dependency_sink=original)
    with pytest.raises(RuntimeError) as caught:fn(b'owned')
    assert caught.value is error and not header and not fn.reader_trial_status['attempted']
    assert 'EXAMPLE-private-' not in repr(fn.reader_trial_status)


@pytest.mark.parametrize('raw',[b'bad\n',b'{}\n',b'{"schema":1,"schema":2}\n',b'[]\n'])
def test_malformed_or_duplicate_original_records_are_not_reinterpreted_as_trial(raw,tmp_path):
    fn,_,_,original,header,_=setup(tmp_path)
    assert fn(raw) is None and original==[raw] and not header
    assert fn.reader_trial_status['stage']=='dependency_export'


def test_later_unknown_source_callback_is_not_called_or_replaced(tmp_path,monkeypatch):
    fn,_,_,original,header,_=setup(tmp_path);called=[]
    def foreign(*args,**kwargs):called.append(True);raise AssertionError
    monkeypatch.setattr(reader_trials,'run_header_trials',foreign)
    assert fn(b'owned') is None and original==[b'owned'] and not called and not header
    assert reader_trials.run_header_trials is foreign and fn.reader_trial_status['stage']=='source_callbacks'


def test_unknown_digest_callback_cannot_authenticate_its_own_source(tmp_path):
    _,base,cfg,_,_,source=setup(tmp_path)
    with pytest.raises(ValueError,match='CONTEXT_READER_UNVERIFIED'):
        subject.create_worker_header_sink(cfg,dependency_config_sha256='f'*64,expected_model_source_sha256='1'*64,
            reader_module=reader_trials,sensor_module=sensor,context_reader=base._context,read_source=source,
            code_digest=lambda code:'0'*64,dependency_sink=lambda raw:None,header_sink=lambda raw:None)


@pytest.mark.parametrize('short',[False,True])
def test_header_sink_error_or_short_result_never_changes_original_return_or_records_native_success(short,tmp_path):
    def output(raw):
        if short:return 0
        raise PermissionError('EXAMPLE-private-header-sink-error')
    fn,base,_,original,_,_=setup(tmp_path,header_sink=output)
    raw=subject.canonical(typed_export(base))+b'\n'
    assert fn(raw) is None and original==[raw] and not fn.reader_trial_status['header_exported']
    assert fn.reader_trial_status['gap'] and 'EXAMPLE-private-' not in repr(fn.reader_trial_status)
    if sys.platform=='linux':assert fn.reader_trial_status['stage']=='header_export'
    else:assert fn.reader_trial_status['stage']=='body_and_actor'


def test_inherited_instance_does_not_run_a_new_trial_or_replace_original_sink(tmp_path,monkeypatch):
    fn,_,_,original,header,_=setup(tmp_path)
    current=os.getpid();monkeypatch.setattr(subject.os,'getpid',lambda:current+100000)
    assert fn(b'owned') is None and original==[b'owned'] and not header
    assert fn.reader_trial_status['gap']=='inherited_header_sink_inactive'


def test_real_existing_worker_collector_missing_actor_output_is_preserved_and_not_used_to_run_header(tmp_path):
    from guard_sglang.native_b import loaded_dependencies_observation as existing
    from test_native_b_loaded_dependencies import frame
    fn,base,_,original,header,_=setup(tmp_path);cfg,_=frame()
    collector=existing.create_current_worker_collector(cfg,fn)
    result=collector(typed_export(base)['trigger'])
    assert len(original)==1 and collector.status['export_callback_returned']
    assert result['gaps'] and not header and not fn.reader_trial_status['header_called']
    assert json.loads(original[0])['packet']==result and fn.reader_trial_status['gap']
