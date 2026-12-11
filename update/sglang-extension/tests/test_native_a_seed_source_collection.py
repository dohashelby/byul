"""OWN EXAMPLE source-only metadata through existing sealed sampling recipe."""
from copy import deepcopy
from dataclasses import replace
import types,os
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a import sglang_reuse_a_sampling_seed as seed
from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
from guard_sglang.native_a.sglang_reuse_a_sampling_session import SglangReuseASamplingSession,SCHEMA,PROFILE
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
from test_native_a_sampling_seed_helper import unit
from test_native_a_seed_runtime_probe import specimen


def original(tmp_path,monkeypatch,version):
    site,scope,row,info,events,gaps,monitor,owner,observer,*_=unit(tmp_path,monkeypatch,version)
    monitor.close()
    wrapper,source,raw,_=specimen(tmp_path,version)
    site=replace(site,wrapper_codes=wrapper.wrapper_codes,wrapper_code_sha256=wrapper.wrapper_code_sha256)
    ctx=observer.context();ctx['uid']=os.getuid()
    torch=types.ModuleType('torch');torch.__file__=str(source.parent/'__init__.py')
    _,_,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    scope['context_sha256']=sha256_hex(canonical_json(ctx))
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    metadata=seed.probe_seed_runtime_sources((site,),runtime_module=torch,scope_sha256=receipt['cohort_sha256'],
        context_provider=lambda:ctx,code_digest=code_digest)
    assert metadata['observed_wrappers'][0]['loaded_code_matches_public_source']
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],session=receipt['session'],
        input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],settings_sha256=receipt['config_sha256'],
        sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],writer_helper_sha256=BASE_SHA256,
        context=ctx,producer_authenticated=False)
    rows=[('START',start),('SEED_SITE',seed.seed_site_descriptor(site)),('SEED_RUNTIME_SOURCE',metadata),('END',{'reason':'SEALED'})]
    def parse(selected=rows):
        previous='0'*64;lines=[]
        for seq,(event,payload) in enumerate(selected):
            wire=canonical_json(dict(seq=seq,event=event,monotonic_ns=seq+1,previous_sha256=previous,payload=payload))+b'\n'
            lines.append(wire);previous=sha256_hex(wire)
        return parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)[1]
    return metadata,rows,parse,site,owner,observer,torch,receipt


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_diagnostic_is_preserved_without_new_argument_or_device_qualification(version,tmp_path,monkeypatch):
    metadata,rows,parse,*_=original(tmp_path,monkeypatch,version);result=parse()
    actual=result['seed_runtime_source_diagnostic']
    assert actual['observed'] and actual['record']==metadata
    assert not actual['argument_reader_verified'] and not actual['approved_source_verified']
    assert not result['whole_scope_complete']
    assert result['seed_helper_review']['pairs']==[] and not result['seed_dispatch_review']['seed_argument_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['cohort','context','version','claim','raw','path','fd','source','abi-names','unknown-gap','duplicate','before-site','after-site'])
def test_resealed_changed_scope_or_source_metadata_cannot_be_qualified(version,damage,tmp_path,monkeypatch):
    value,rows,parse,*_=original(tmp_path,monkeypatch,version);row=value['observed_wrappers'][0]
    if damage=='cohort':value['scope_sha256']='f'*64
    elif damage=='context':value['context']['pid']+=1
    elif damage=='version':value['version']='0.5.22' if version=='0.5.23' else '0.5.23'
    elif damage=='claim':value['seed_argument_verified']=True
    elif damage=='raw':row['public_source']['raw']='OWN-RAW-NOT-PERMITTED'
    elif damage=='path':row['public_source']['relative_path']='../outside.py'
    elif damage=='fd':row['public_source']['file_identity'][5]+=1
    elif damage=='source':row['public_source']=None
    elif damage=='abi-names':row['argument_abi']['variadic_names']=[{},'kwargs']
    elif damage=='unknown-gap':value['gaps']=['OWN_UNKNOWN']
    elif damage=='duplicate':rows.insert(3,deepcopy(rows[2]))
    elif damage=='before-site':rows[1],rows[2]=rows[2],rows[1]
    else:rows.insert(3,deepcopy(rows[1]))
    with pytest.raises(ValueError,match='SGLANG_SEED_'):parse()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('gap',[False,True])
def test_saved_recording_without_source_probe_stays_readable_and_unqualified(version,gap,tmp_path,monkeypatch):
    value,rows,parse,*_=original(tmp_path,monkeypatch,version)
    if gap:rows[2]=('SEED_RUNTIME_SOURCE_GAP',dict(code='SEED_RUNTIME_PUBLIC_SOURCE_UNAVAILABLE',producer_authenticated=False))
    else:rows.pop(2)
    result=parse()['seed_runtime_source_diagnostic']
    assert not result['observed'] and result['record'] is None and not result['argument_reader_verified']
    assert result['gap']==('SEED_RUNTIME_PUBLIC_SOURCE_UNAVAILABLE' if gap else None)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_finite_session_hook_emits_source_metadata_before_monitor_attach(version,tmp_path,monkeypatch):
    value,rows,parse,site,owner,observer,torch,receipt=original(tmp_path,monkeypatch,version)
    torch.Tensor=observer.tensor;monkeypatch.setitem(__import__('sys').modules,'torch',torch)
    def prepare(*args,point,**kwargs):
        if point!=site.point:raise ValueError('OWN finite unavailable helper')
        return site
    monkeypatch.setattr(seed,'prepare_seed_site',prepare)
    module=types.ModuleType('OWN_SOURCE_ONLY');module.Sampler=type(owner);module.__file__=str(tmp_path/'own-inert-seed.py')
    emitted=[]
    session=types.SimpleNamespace(seed_observer=None,seed_failed=False,release={'version':version},processing_site=observer.forward,
        base=types.SimpleNamespace(_context=lambda:dict(value['context']),code_digest=code_digest),cohort_sha256=receipt['cohort_sha256'],
        binding=types.SimpleNamespace(seed_helper_rows=lambda *a:None),fields=observer.fields,object_fingerprint=observer.object_id,
        emit=lambda event,payload:emitted.append((event,payload)),_attach_seed=lambda:None)
    SglangReuseASamplingSession._seed_module(session,module)
    assert session.seed_observer is not None and not session.seed_failed
    probes=[payload for name,payload in emitted if name=='SEED_RUNTIME_SOURCE']
    assert len(probes)==1 and not probes[0]['seed_argument_verified']
    assert probes[0]['scope_sha256']==receipt['cohort_sha256']
