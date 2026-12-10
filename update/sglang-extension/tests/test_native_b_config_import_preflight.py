"""Owned source namespaces/read-only self-proc; no installed engine/import."""
import os,sys,tempfile,time,types
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import config_import_preflight as host,config_import_observation as raw,process_observation
from test_native_b_initialization import CONTEXT

AUTO_SOURCE=b'''CALLED=[]
class AutoConfig:
    @classmethod
    def from_pretrained(cls,path,**kwargs):
        trust_remote_code=kwargs.get('trust_remote_code')
        has_remote_code=True
        has_local_code=False
        CALLED.append(1)
        raise AssertionError('must never execute native method in preflight')
'''


def frame(directory,version,case='normal'):
    root=Path(__file__).resolve().parents[4]
    fixed=root/'output/sglang-abc-dev-first-20261203/B/closure-r31/fixed-source'/version/'sglang/srt/utils/hf_transformers/config.py'
    hf_raw=fixed.read_bytes();hf_file=Path(directory)/'hf.py';hf_file.write_bytes(hf_raw);hf_file.chmod(0o600)
    auto_raw=AUTO_SOURCE.replace(b'        has_local_code=False\n',b'') if case=='locals' else AUTO_SOURCE
    auto_file=Path(directory)/'auto.py';auto_file.write_bytes(auto_raw);auto_file.chmod(0o600)
    auto=types.ModuleType(raw.AUTO);auto.__file__=str(auto_file)
    exec(compile(auto_raw,str(auto_file),'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(auto))
    hf=types.ModuleType(raw.HF);hf.__file__=str(hf_file)
    vars(hf).update(AutoConfig=auto.AutoConfig)
    # Preserve FULL-module compiler symbol decisions. Compiling a detached
    # class AST changed bytecode/line tables despite equal source and names.
    # Select the original compiled code without executing module/class/body.
    work=[compile(hf_raw,str(hf_file),'exec',dont_inherit=True,optimize=sys.flags.optimize)];code=None
    while work:
        value=work.pop()
        if value.co_qualname=='HfModelConfigParser.parse':code=value;break
        work.extend(c for c in value.co_consts if type(c) is types.CodeType)
    assert code is not None
    body=types.FunctionType(code,vars(hf))
    hf.HfModelConfigParser=type('HfModelConfigParser',(),{'__module__':raw.HF,'parse':body})
    if case=='descriptor':
        method=vars(auto.AutoConfig)['from_pretrained'].__func__;auto.AutoConfig.from_pretrained=method
    if sys.platform=='linux':metadata=process_observation.inspect_process(os.getpid());context=metadata['source_process_context']
    else:
        from test_native_b_process import world_process
        metadata=deepcopy(world_process()[1]['packet']['observed_identity']);context={**CONTEXT,'pid':os.getpid()}
        metadata.update(context=deepcopy(context),source_process_context=deepcopy(context),namespace_pid_chain=[context['pid']])
        metadata.update(observed_started_ns=time.monotonic_ns(),observed_finished_ns=time.monotonic_ns())
    if case=='actor':
        context={**context,'start_ticks':context['start_ticks']+1}
        metadata['context']['start_ticks']=context['start_ticks'];metadata['source_process_context']=deepcopy(context)
    if case=='executable':metadata['executable_inode']+=1
    config={'schema':'guard-sglang-config-import-preflight-input/1','version':version,
        **{key:'a'*64 for key in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256')},
        'input_kind':'EXAMPLE','expected_context':context,'expected_identity':{key:deepcopy(metadata[key]) for key in raw.IDENTITY},
        'selection_observed_finished_ns':metadata['observed_finished_ns']+(20000000000 if case=='selection-time' else 0),
        'hf_source_sha256':sha256_hex(hf_raw),
        'auto_config_source_sha256':None if case=='missing-approval' else '0'*64 if case=='source' else sha256_hex(auto_raw),
        'dependencies':host._dependencies()}
    return config,{raw.HF:hf,raw.AUTO:auto},auto


def envelope(config,packet):
    return {'source_before_sha256':host.SOURCE_SHA256,'source_after_sha256':host.SOURCE_SHA256,
        'input_sha256':sha256_hex(raw.canonical(config)),'binding_before_sha256':config['binding_sha256'],
        'binding_after_sha256':config['binding_sha256'],'packet':packet,'data_origin':'EXAMPLE',
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal','missing-approval','source','descriptor','locals','actor','executable','selection-time'])
def test_existing_fixed_sources_and_selected_classmethod_binding_without_native_execution(version,case):
    with tempfile.TemporaryDirectory(prefix='owned-b89-') as directory:
        config,table,auto=frame(directory,version,case);packet=raw.observe(config,module_table=table)
        result=host.project_config_import_preflight(envelope(config,packet),config=config)
    assert result['selected_source_binding_preflight_qualified']==(sys.platform=='linux' and case=='normal')
    assert not auto.CALLED and not result['actual_method_called'] and not result['resolved_trust_decision_observed']
    assert not result['import_authorization_verified'] and not result['whole_check_verified']
    if sys.platform=='linux' and case=='missing-approval':
        assert result['hf_parser_source']['selected_current_body_file_correspondence']
        assert result['auto_config_source'] is None and 'auto_config_source_approval_unavailable' in result['missing']
        assert result['selected_callable']['code_filename_sha256']==sha256_hex(auto.__file__.encode())
    if sys.platform=='linux' and case=='source':assert 'selected_auto_config_source_unverified' in result['missing']
    if sys.platform=='linux' and case=='descriptor':assert 'selected_auto_config_class_or_method_unavailable' in result['missing']
    if sys.platform=='linux' and case=='locals':assert 'auto_config_probe_fields_unavailable' in result['missing']
    if sys.platform!='linux':assert 'observer_or_source_inspection_unavailable' in result['missing']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_default_real_worker_module_table_absence_is_a_gap_not_an_import_or_fallback(version):
    with tempfile.TemporaryDirectory(prefix='owned-b89-') as directory:
        config,_,auto=frame(directory,version);packet=raw.observe(config)
        result=host.project_config_import_preflight(envelope(config,packet),config=config)
    assert not result['selected_source_binding_preflight_qualified'] and result['missing']
    assert not auto.CALLED and result['module_table_scope']=='current_worker_sys_modules'


@pytest.mark.parametrize('damage',['base-source','approval-shape','upgrade','binding','cleanup'])
def test_unverified_dependency_or_wire_cannot_become_a_qualified_import(damage):
    with tempfile.TemporaryDirectory(prefix='owned-b89-') as directory:
        config,table,auto=frame(directory,'0.5.23')
        if damage=='base-source':
            config['dependencies']['base']='AA=='
            with pytest.raises(ValueError,match='DEPENDENCY_UNVERIFIED'):raw.observe(config,module_table=table)
            return
        if damage=='approval-shape':
            config['auto_config_source_sha256']=[]
            with pytest.raises(ValueError,match='INPUT_UNVERIFIED'):raw.observe(config,module_table=table)
            return
        packet=raw.observe(config,module_table=table);wire=envelope(config,packet)
        if damage=='upgrade':
            packet['actual_method_called']=True
            with pytest.raises(ValueError,match='PACKET_UNVERIFIED'):host.project_config_import_preflight(wire,config=config)
            return
        if damage=='binding':wire['binding_after_sha256']='0'*64
        else:wire['transport_report']['cleanup_errors']=['OWNED_FINISH_UNCONFIRMED']
        result=host.project_config_import_preflight(wire,config=config)
        assert not result['selected_source_binding_preflight_qualified']
        assert 'config_import_target_transport_or_cleanup_unverified' in result['missing']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal','missing-approval','missing-worker'])
def test_existing_worker_join_prepares_only_matching_image_and_preserves_missing_approval(version,case,tmp_path,monkeypatch):
    from test_native_b_worker_dependency_join import example
    encoded,args=example(tmp_path,monkeypatch,version);cfg=args['config']['artifact_config']
    from test_native_b_process import world_process
    metadata=deepcopy(world_process()[1]['packet']['observed_identity'])
    metadata.update(context=deepcopy(cfg['expected_context']),source_process_context=deepcopy(cfg['expected_context']),
        namespace_pid_chain=[cfg['expected_context']['pid']],observed_started_ns=args['envelope']['packet']['finished_ns']+1,
        observed_finished_ns=args['envelope']['packet']['finished_ns']+2)
    if case=='missing-worker':
        for row in args['capture']['projection']['recordings']:row['summary']['worker_config_references'][0]['source_pair_verified']=False
    result=host.prepare_config_import_preflight(encoded,primary_kwargs=args,worker_metadata=metadata,expected_image_proof_sha256=cfg['image_proof_sha256'],
        auto_config_source_sha256=None if case=='missing-approval' else 'f'*64)
    assert result['worker_input_ready']==(case!='missing-worker')
    assert not result['actual_method_called'] and not result['whole_check_verified']
    if case=='missing-worker':assert result['config'] is None
    else:
        assert result['config']['expected_context']==cfg['expected_context']
        recipe=host.config_import_preflight_contract(result['config']);assert recipe['inside_selected_existing_worker_required']
        if case=='missing-approval':assert result['config']['auto_config_source_sha256'] is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_producer_unsupported_runtime_branch_is_consumed_as_missing(version,monkeypatch):
    with tempfile.TemporaryDirectory(prefix='owned-b89-') as directory:
        config,table,auto=frame(directory,version)
        monkeypatch.setattr(raw,'sys',types.SimpleNamespace(implementation=types.SimpleNamespace(name='cpython'),
            version_info=types.SimpleNamespace(major=3,minor=13,micro=0),flags=types.SimpleNamespace(optimize=0),modules={}))
        packet=raw.observe(config,module_table=table)
        result=host.project_config_import_preflight(envelope(config,packet),config=config)
    assert result['python_runtime']['minor']==13 and 'python_runtime_or_mode_unsupported' in result['missing']
    assert not result['selected_source_binding_preflight_qualified'] and not result['actual_method_called']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_fixture_module_table_is_never_accepted_as_a_field_worker(version):
    with tempfile.TemporaryDirectory(prefix='owned-b89-') as directory:
        config,table,auto=frame(directory,version);config['input_kind']='FIELD'
        packet=raw.observe(config,module_table=table);wire=envelope(config,packet);wire['data_origin']='FIELD_CANDIDATE'
        result=host.project_config_import_preflight(wire,config=config)
    assert 'explicit_module_table_not_field_input' in result['missing']
    assert not result['selected_source_binding_preflight_qualified'] and not auto.CALLED
