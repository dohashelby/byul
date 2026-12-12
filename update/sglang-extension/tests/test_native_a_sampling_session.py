"""Original Writer and real source/code setup only; no engine code executes."""
import json
import os
from pathlib import Path
import sys
import types
import uuid
import subprocess
from copy import deepcopy

import pytest
from guard.adapters import vllm_lifecycle_sensor as original_base
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_session import SglangReuseASamplingSession,SCHEMA
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
from guard_sglang.native_a.sglang_reuse_a_sampling_binding import binding_source_release
from test_native_a_native_membership import private_bridge
from test_native_a_exact_asgi import fixture as exact_fixture
from test_native_a_identity_collection import template
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership


def torch_specimen(monkeypatch):
    class OpaqueTensor(list):add_=list.append
    torch=types.ModuleType('torch');torch.tensor=dict;torch.Tensor=OpaqueTensor;torch.where=slice
    monkeypatch.setitem(sys.modules,'torch',torch);return torch


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_separate_private_writer_and_actual_fixed_source_setup_add_two_original_code_sites_without_wrapping(
        version,tmp_path,monkeypatch):
    base=types.ModuleType('_owned_unit_sampling_immutable_base');base.__file__=original_base.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    parent=base.Writer
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    context=base._context();scope=deepcopy(exact_fixture(version)[0].scope)
    keyfile='input-path-req08-key.json'
    scope.update(identity_session_sha256=prepared['private_files'][keyfile]['sha256'],
        context_sha256=sha256_hex(canonical_json(context)))
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    all_assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    root=tmp_path/'root';directory=root/'data'/receipt['session'];directory.mkdir(parents=True,mode=0o700)
    for name,raw in all_assets.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    input_dir=tmp_path/'input'/prepared['session'];input_dir.mkdir(parents=True,mode=0o700)
    input_session,key,key_sha=decode_key(private[keyfile]);member=SglangReuseANativeMembership(input_dir,scope)
    member.bind(input_session,key,key_sha)
    native_open=base._open_directory
    # Explicit unit filesystem mapping. This is not an installed target/source
    # qualification, and the original immutable helper source is unchanged.
    base._open_directory=lambda path:native_open(str(directory))
    sample=receipt['session'];config=receipt['config']
    table={name:dict(source_sha256=pin['sha256'],code_sha256='b'*64)
        for name,pin in binding_source_release(version)['modules'].items()}
    torch=torch_specimen(monkeypatch)
    session=SglangReuseASamplingSession(base,version=version,session=sample,input_session=member.session,
        cohort_sha256=receipt['cohort_sha256'],tool_id=3,config=config,config_sha256=receipt['config_sha256'],
        source_modules=table,membership=member,fields=lambda obj:vars(obj),source_receipt_sha256='d'*64,
        object_fingerprint=lambda obj:sha256_hex(('unit-object:'+str(id(obj))).encode()))
    functions=[]
    try:
        for point,pin in sampling_source_release(version)['points'].items():
            raw=(Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/pin['path']).read_bytes()
            path=tmp_path/pin['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            found=[];apply=[]
            def visit(code):
                if code.co_qualname==point:found.append(code)
                if code.co_qualname=='BatchedMinNewTokensPenalizer._apply':apply.append(code)
                for value in code.co_consts:
                    if type(value) is types.CodeType:visit(value)
            visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0));assert len(found)==1
            namespace={'__name__':pin['module'],'torch':torch}
            function=types.FunctionType(found[0],namespace)
            module=types.ModuleType(pin['module']);module.__file__=str(path)
            cls,name=point.split('.')
            methods={name:classmethod(function) if name=='from_schedule_batch' else function}
            if apply:methods['_apply']=types.FunctionType(apply[0],namespace)
            setattr(module,cls,type(cls,(),methods))
            session.on_module(module);session.on_module(module)
            descriptor=vars(vars(module)[cls])[name]
            assert (descriptor.__func__ if type(descriptor) is classmethod else descriptor) is function
            functions.append(function)
        assert not session.failed and len(session.sites)==len(session.monitor.sites)==2
        for f in functions:
            expected=sys.monitoring.events.CALL
            expected|=sys.monitoring.events.PY_RETURN
            assert sys.monitoring.get_local_events(3,f.__code__)==expected
        assert session.info_return_observer is not None and not session.info_return_failed
        assert session.minimum_return_observer is not None and not session.minimum_return_failed
        assert session.minimum_apply_observer is not None and not session.minimum_apply_failed
        assert base.Writer is parent
    finally:session.close()
    assert sys.monitoring.get_tool(3) is None
    assert all(sys.monitoring.get_local_events(3,f.__code__)==0 for f in functions)
    recordings=list(directory.glob('pid-*.jsonl'));assert len(recordings)==1
    rows=[json.loads(line) for line in recordings[0].read_bytes().splitlines()]
    assert [row['event'] for row in rows if row['event']!='MINIMUM_APPLY_SITE']==['START','SITE','SITE','END']
    assert sum(row['event']=='MINIMUM_APPLY_SITE' for row in rows)==1
    assert rows[0]['payload']['schema']==SCHEMA
    assert rows[0]['payload']['input_session']==member.session and rows[0]['payload']['session']==sample
    assert rows[-1]['payload']['reason']=='SEALED'
    assert rows[0]['payload']['producer_authenticated'] is False
    parsed,summary=evidence_contract('sglang_owned_sampling_parse',recordings[0].read_bytes(),receipt=receipt,prepared=prepared)
    assert summary['recording_closed'] is True and len(summary['sites'])==2
    assert summary['host_call_review']['pairs']==[]
    assert 'sampling_host_scalar_native_return_unobserved' in summary['gaps']
    capture=evidence_contract('sglang_owned_sampling_capture',receipt,prepared,reader_template=template())
    # Relocate only the fixture root constant; production reader/hash are intact.
    reader=capture['reader_source'].replace("ROOT = Path('/guard-lifecycle')",'ROOT = Path('+repr(str(root))+')')
    done=subprocess.run([sys.executable,'-I','-c',reader],check=True,capture_output=True)
    packet=json.loads(done.stdout);projected=capture['project'](packet)
    assert projected['recordings'][0]['sha256']==sha256_hex(recordings[0].read_bytes())
    assert projected['all_current_process_contexts_verified'] is True  # Actual local CPU process metadata only.
    assert projected['producer_authenticated'] is projected['whole_scope_complete'] is False
    # Wrong session/source and extra raw fields cannot enter this new wire,
    # even if someone recomputes a syntactically consistent hash chain.
    for damage in ('session','sensor','extra'):
        altered=deepcopy(rows)
        if damage=='session':altered[0]['payload']['session']='0'*32
        elif damage=='sensor':altered[0]['payload']['sensor_sha256']='0'*64
        else:altered[1]['payload']['raw_tokens']='UNIT-FORBIDDEN-FIELD'
        previous='0'*64;wire=[]
        for row in altered:
            row['previous_sha256']=previous
            line=canonical_json(row)+b'\n';wire.append(line);previous=sha256_hex(line)
        with pytest.raises(ValueError,match='SGLANG_SAMPLING_'):
            evidence_contract('sglang_owned_sampling_parse',b''.join(wire),receipt=receipt,prepared=prepared)
    no_end=b''.join(recordings[0].read_bytes().splitlines(keepends=True)[:-1])
    _,limited=evidence_contract('sglang_owned_sampling_parse',no_end,receipt=receipt,prepared=prepared)
    assert limited['recording_closed'] is False and 'sampling_recording_end_unobserved' in limited['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',[None,'missing-stop','extra-asset','seed-hash'])
def test_explicit_private_input_configuration_installs_separate_sampling_loader_and_keeps_old_wire_closed(
        version,damage,tmp_path,monkeypatch):
    import contextvars
    from guard_sglang.native_a import sglang_reuse_a_input_path_sensor as sensor
    from guard_sglang.native_a.sglang_reuse_a_input_sources import release
    base=types.ModuleType('_owned_unit_sampling_configured_input_base');base.__file__=original_base.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    helper=types.ModuleType('_owned_unit_sampling_configured_key_helper')
    helper.__file__=str(Path(sensor.__file__).with_name('sglang_reuse_a_identity_sensor.py'))
    exec(compile(Path(helper.__file__).read_bytes(),helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    def dependency(path,digest):
        raw=Path(path).read_bytes()
        if sha256_hex(raw)!=digest:raise ValueError('UNIT_DEPENDENCY_HASH_CHANGED')
        return raw
    helper._dependency=dependency
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(exact_fixture(version)[0].scope);context=base._context();keyfile='input-path-req08-key.json'
    scope.update(identity_session_sha256=prepared['private_files'][keyfile]['sha256'],
        context_sha256=sha256_hex(canonical_json(context)))
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    all_assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    spec=evidence_contract('sglang_owned_sampling_install_spec',receipt,prepared,source_receipt_sha256='d'*64)
    root=tmp_path/'root';root.mkdir(mode=0o700)
    for name,raw in all_assets.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600 if name==receipt['settings_name'] else 0o444)
        with os.fdopen(fd,'wb') as stream:stream.write(raw)
    input_dir=root/'data'/prepared['session'];input_dir.mkdir(parents=True,mode=0o700)
    sampling_dir=root/'data'/receipt['session'];sampling_dir.mkdir(mode=0o700)
    member_root=tmp_path/'members';member_root.mkdir(mode=0o700)
    members=sensor.SglangReuseANativeMembershipCohort(member_root,prepared['cohort_selection_scopes'],prepared['session'])
    for member in members.members.values():member.directory.mkdir(parents=True,mode=0o700)
    monkeypatch.setattr(sensor,'ROOT',root)
    source_before=set(release(version)['sources'])
    if damage:
        broken=json.loads(json.dumps(spec))
        if damage=='missing-stop':broken['asset_metadata'].pop('owned_a/sglang_reuse_a_sampling_stop.py')
        elif damage=='extra-asset':broken['asset_metadata']['owned_a/unknown.py']=dict(sha256='0'*64,bytes=1)
        else:broken['asset_metadata']['owned_a/sglang_reuse_a_sampling_seed.py']['sha256']='0'*64
        with pytest.raises(ValueError):
            sensor.configure(base,release(version),private[keyfile],'req08',helper,
                request_context=contextvars.ContextVar('owned-unit-invalid-sampling',default=None),asgi_middleware=lambda app:app,
                native_membership=members,sampling_observer=broken)
        return
    sensor.configure(base,release(version),private[keyfile],'req08',helper,
        request_context=contextvars.ContextVar('owned-unit-sampling',default=None),asgi_middleware=lambda app:app,
        native_membership=members,sampling_observer=spec)
    assert base.__file__==sensor.__file__  # Exercise real configured-base contract.
    opened=base._open_directory
    def mapped(path):
        if path==prepared['data_directory']:return opened(str(input_dir))
        if path==receipt['config']['output_dir']:return opened(str(sampling_dir))
        return opened(path)
    base._open_directory=mapped  # Unit filesystem mapping only, no target setup.
    config=dict(session=prepared['session'],output_dir=prepared['data_directory'],
        control_path=prepared['data_directory']+'/SEALED')
    settings=assets['input-path-req08-settings.json']
    observer=base.Observer(config,sha256_hex(settings));base._OBSERVER=observer
    torch=torch_specimen(monkeypatch)
    try:
        for point,pin in sampling_source_release(version)['points'].items():
            raw=(Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/pin['path']).read_bytes()
            path=tmp_path/pin['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            compiled=compile(raw,str(path),'exec',dont_inherit=True,optimize=0);found=[];apply=[]
            def visit(code):
                if code.co_qualname==point:found.append(code)
                if code.co_qualname=='BatchedMinNewTokensPenalizer._apply':apply.append(code)
                for value in code.co_consts:
                    if type(value) is types.CodeType:visit(value)
            visit(compiled);assert len(found)==1
            namespace={'__name__':pin['module'],'torch':torch}
            function=types.FunctionType(found[0],namespace)
            cls,name=point.split('.');module=types.ModuleType(pin['module']);module.__file__=str(path)
            methods={name:classmethod(function) if name=='from_schedule_batch' else function}
            if apply:methods['_apply']=types.FunctionType(apply[0],namespace)
            setattr(module,cls,type(cls,(),methods))
            monkeypatch.setitem(sys.modules,pin['module'],module)
            observer.instrument(module)
            info=dict(source_sha256=pin['sha256'],code_sha256=base.code_digest(compiled))
            observer.modules[pin['module']]=info;observer.emit('MODULE',dict(module=pin['module'],verified=True,**info))
        assert not observer.sampling_failed and len(observer.sampling_session.sites)==2
        assert observer.sampling_session.info_return_observer is not None and not observer.sampling_session.info_return_failed
        assert observer.sampling_session.minimum_return_observer is not None and not observer.sampling_session.minimum_return_failed
        assert observer.sampling_session.minimum_apply_observer is not None and not observer.sampling_session.minimum_apply_failed
        from guard_sglang.native_a.sglang_reuse_a_sampling_processing import processing_source_release
        pin=processing_source_release(version)
        raw=(Path(os.environ['BYUL_A_PROCESSING_SOURCE_ROOT'])/version/'python'/pin['path']).read_bytes()
        path=tmp_path/pin['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        compiled=compile(raw,str(path),'exec',dont_inherit=True,optimize=0);codes={}
        def collect(code):
            if code.co_qualname in {'Sampler.forward','_trace_e2e_sampler'}:codes[code.co_qualname]=code
            for value in code.co_consts:
                if type(value) is types.CodeType:collect(value)
        collect(compiled);assert len(codes)==2
        sampler=types.ModuleType(pin['module']);sampler.__file__=str(path)
        original=types.FunctionType(codes['Sampler.forward'],{'__name__':pin['module']})
        sampler.Sampler=type('Sampler',(),{'forward':original})
        sampler._trace_e2e_sampler=types.FunctionType(codes['_trace_e2e_sampler'],{'__name__':pin['module']})
        monkeypatch.setitem(sys.modules,pin['module'],sampler);observer.instrument(sampler)
        info=dict(source_sha256=pin['sha256'],code_sha256=base.code_digest(compiled))
        observer.modules[pin['module']]=info;observer.emit('MODULE',dict(module=pin['module'],verified=True,**info))
        assert observer.sampling_session.processing_attached and not observer.sampling_session.processing_failed
        assert vars(sampler.Sampler)['forward'] is original
        assert sys.monitoring.get_local_events(3,original.__code__)==sys.monitoring.events.CALL|sys.monitoring.events.PY_RETURN
        from guard_sglang.native_a.sglang_reuse_a_token_transfer import transfer_source_release,BATCH,COMMON,HELPER
        torch.Tensor=type('OwnedOpaqueStagingTensor',(),{})
        for module_name in (COMMON,BATCH):
            pin=transfer_source_release(version)['modules'][module_name]
            raw=(Path(os.environ['BYUL_A_TOKEN_TRANSFER_SOURCE_ROOT'])/version/'python'/pin['path']).read_bytes()
            path=tmp_path/pin['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            compiled=compile(raw,str(path),'exec',dont_inherit=True,optimize=0);loaded={}
            wanted={HELPER} if module_name==COMMON else {'ScheduleBatch.prepare_for_extend','Req.__init__'}
            def transfer_code(code):
                if code.co_qualname in wanted:loaded[code.co_qualname]=code
                for child in code.co_consts:
                    if type(child) is types.CodeType:transfer_code(child)
            transfer_code(compiled);assert set(loaded)==wanted
            module=types.ModuleType(module_name);module.__file__=str(path)
            if module_name==COMMON:
                setattr(module,HELPER,types.FunctionType(loaded[HELPER],vars(module)))
            else:
                setattr(module,HELPER,vars(sys.modules[COMMON])[HELPER])
                module.ScheduleBatch=type('ScheduleBatch',(),{'prepare_for_extend':types.FunctionType(loaded['ScheduleBatch.prepare_for_extend'],vars(module))})
                module.Req=type('Req',(),{'__init__':types.FunctionType(loaded['Req.__init__'],vars(module))})
            monkeypatch.setitem(sys.modules,module_name,module);observer.instrument(module)
            info=dict(source_sha256=pin['sha256'],code_sha256=base.code_digest(compiled))
            observer.modules[module_name]=info;observer.emit('MODULE',dict(module=module_name,verified=True,**info))
        assert observer.sampling_session.transfer_attached and not observer.sampling_session.transfer_failed
        assert len(observer.sampling_session.monitor.call_observers)==2  # Processing + CPU transfer, one owned slot.
        from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import CHAT
        raw=(Path(os.environ['BYUL_A_TEMPLATE_COUNT_SOURCE_ROOT'])/version/'python/sglang/srt/entrypoints/openai/serving_chat.py').read_bytes()
        path=tmp_path/'sglang/srt/entrypoints/openai/serving_chat.py';path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        compiled=compile(raw,str(path),'exec',dont_inherit=True,optimize=0);selected=[]
        def renderer_code(code):
            if code.co_qualname in {'OpenAIServingChat._render_and_encode_chat_template','OpenAIServingChat._convert_to_internal_request'}:selected.append(code)
            for value in code.co_consts:
                if type(value) is types.CodeType:renderer_code(value)
        renderer_code(compiled);assert len(selected)==2
        renderer=types.ModuleType(CHAT);renderer.__file__=str(path)
        methods={code.co_name:types.FunctionType(code,{'__name__':CHAT}) for code in selected}
        original_renderer=methods['_render_and_encode_chat_template']
        renderer.OpenAIServingChat=type('OpenAIServingChat',(),methods)
        monkeypatch.setitem(sys.modules,CHAT,renderer);observer.instrument(renderer)
        info=dict(source_sha256=sha256_hex(raw),code_sha256=base.code_digest(compiled))
        observer.modules[CHAT]=info;observer.emit('MODULE',dict(module=CHAT,verified=True,**info))
        wrapped=vars(renderer.OpenAIServingChat)['_render_and_encode_chat_template']
        assert wrapped.__wrapped__ is original_renderer  # Source setup only, never execute it.
        writer=observer._writer();before=writer.seq
        for module,info in observer.modules.items():writer.write('MODULE',dict(module=module,verified=True,inherited=True,**info))
        assert writer.seq==before+2  # Existing BATCH/CHAT sources remain; processing/common-only sources do not.
        writer.close('SEALED');observer.sampling_session.close()
    finally:observer.close()
    raw=next(input_dir.glob('pid-*.jsonl')).read_bytes()
    _,summary=evidence_contract('sglang_owned_input_parse',raw,prepared)
    assert summary['recording_closed'] is True and summary['whole_check_complete'] is False
    sample=next(sampling_dir.glob('pid-*.jsonl')).read_bytes()
    _,summary=evidence_contract('sglang_owned_sampling_parse',sample,receipt=receipt,prepared=prepared)
    assert summary['recording_closed'] is True and len(summary['sites'])==2
    assert summary['host_call_review']['pairs']==[]  # No engine function was executed.
    assert summary['processing_review']['pairs']==[]  # Source setup is not execution.
    assert sys.monitoring.get_tool(3) is None
