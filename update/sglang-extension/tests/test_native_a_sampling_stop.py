"""Own inert comparison and exact fixed-source compile-only checks, no engine."""
from copy import deepcopy
from dataclasses import replace
import dis,os,sys,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_stop import (
    SglangReuseAStopComparisonSite,SglangReuseAStopComparisonObserver,_comparison_offsets,
    stop_fingerprint,stop_site_descriptor,stop_site_from_descriptor,review_stop_events,POINT)
from guard_sglang.native_a.sglang_reuse_a_sampling_binding import binding_source_release,BATCH
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingCallMonitor
from test_native_a_exact_asgi import fixture,context
from test_native_a_sampling_seed_membership import specimen


def unit(tmp_path,monkeypatch,version='0.5.23'):
    raw=b'''class Req:
 def _check_str_based_finish(self):
  stop_str="OWNED-STOP"
  tail_str="private OWNED-STOP payload"
  stop_str_in_tail=stop_str in tail_str
  return stop_str_in_tail
'''
    ns={};exec(compile(raw,str(tmp_path/'own-stop.py'),'exec',dont_inherit=True,optimize=0),ns)
    cls=ns['Req'];code=vars(cls)['_check_str_based_finish'].__code__
    pin=binding_source_release(version)['modules'][BATCH]
    site=SglangReuseAStopComparisonSite(version,pin['sha256'],code_digest(code),_comparison_offsets(raw,code),code)
    # Own inert cross-platform metadata fixture, never installed Linux context.
    ctx=context();ctx['pid']=os.getpid();scope=deepcopy(fixture(version)[0].scope)
    key=b'OWNED-EXAMPLE-STOP-KEY-ONLY-32BYT!'
    bound=dict(scope_sha256=sha256_hex(canonical_json(scope)),native_request_hmac_sha256='2'*64,
        membership_record_sha256='3'*64,source_receipt_sha256='4'*64,
        context_sha256=sha256_hex(canonical_json(ctx)),stop_value_hmac_sha256=stop_fingerprint(key,'OWNED-STOP'),
        tail_comparison_result=True)
    events=[];seen=[]
    def provider(actual,frame):
        seen.append((actual,frame.f_code,frame.f_locals['stop_str_in_tail']))
        return dict(bound)
    observer=SglangReuseAStopComparisonObserver(site,binding_provider=provider,context_provider=lambda:ctx,
        emit=lambda e,p:events.append(p))
    torch=types.ModuleType('torch');torch.tensor=dict;monkeypatch.setitem(sys.modules,'torch',torch)
    def inert():return None
    base=SglangReuseASamplingSite(version,'SamplingBatchInfo.from_schedule_batch','own-unused','5'*64,
        code_digest(inert.__code__),(),inert.__code__)
    monitor=SglangReuseASamplingCallMonitor((base,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda *args:(),context_provider=lambda:ctx,emit=lambda *args:None)
    monitor.add_stop_comparison_observer(observer)
    return site,scope,bound,events,seen,monitor,cls,observer


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_local_instruction_observes_only_already_computed_boolean_without_global_hook_or_output(version,tmp_path,monkeypatch):
    site,scope,bound,events,seen,monitor,cls,observer=unit(tmp_path,monkeypatch,version)
    try:
        assert cls()._check_str_based_finish() is True
        assert len(events)==len(seen)==1 and seen[0][2] is True
        assert events[0]['stop_value_hmac_sha256']==bound['stop_value_hmac_sha256']
        assert not events[0]['full_stop_decision_verified'] and not events[0]['output_values_read']
        assert sys.monitoring.get_events(3)==0
        assert sys.monitoring.get_local_events(3,site.code)==sys.monitoring.events.INSTRUCTION
        with pytest.raises(ValueError):monitor.add_stop_comparison_observer(observer)
        with pytest.raises(ValueError):monitor.add_call_observer(site.code,lambda *args:None)
        review=review_stop_events(events,site,scopes={'owned':scope})
        assert len(review['records'])==1 and review['whole_scope_complete'] is False
        assert b'OWNED-STOP' not in canonical_json(review) and b'private' not in canonical_json(review)
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


@pytest.mark.parametrize('damage',['source','scope','context','claim','offset','sequence','result','extra'])
def test_closed_parser_rejects_replay_wrong_scope_or_unsupported_qualification(damage,tmp_path,monkeypatch):
    site,scope,bound,events,seen,monitor,cls,observer=unit(tmp_path,monkeypatch)
    try:cls()._check_str_based_finish()
    finally:monitor.close()
    if damage=='source':events[0]['source_sha256']='0'*64
    elif damage=='scope':events[0]['scope_sha256']='0'*64
    elif damage=='context':events[0]['context_sha256']='0'*64
    elif damage=='claim':events[0]['full_stop_decision_verified']=True
    elif damage=='offset':events[0]['instruction_offset']+=1
    elif damage=='sequence':events+=deepcopy(events)
    elif damage=='result':events[0]['tail_comparison_result']=1
    else:events[0]['tail_str']='forbidden raw field'
    with pytest.raises(ValueError):review_stop_events(events,site,scopes={'owned':scope})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_provider_checks_same_real_Req_witness_before_comparison_metadata(version,monkeypatch):
    provider,prior,frame,row,batch,req,params,table,witness,calls,ctx=specimen(monkeypatch,version)
    site=types.SimpleNamespace(version=version,point=POINT,module=BATCH,code=frame.f_code,
        source_sha256=binding_source_release(version)['modules'][BATCH]['sha256'])
    frame.f_locals=dict(self=req,stop_str='OWNED-STOP',stop_str_in_tail=False)
    result=provider.stop_comparison_binding(site,frame)
    assert result['tail_comparison_result'] is False and result['scope_sha256']==witness['scope_sha256']
    assert calls==[('owned-request',ctx)] and 'OWNED-STOP' not in repr(result)
    assert result['stop_value_hmac_sha256']==stop_fingerprint(provider.member.key,'OWNED-STOP')
    req.rid='not-owned';frame.f_locals['stop_str']=object()
    assert provider.stop_comparison_binding(site,frame) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_tag_bytes_compile_to_one_exact_after_store_instruction_without_engine_execution(version):
    root=Path(__file__).resolve().parents[3].parent/'output/sglang-session-workorders-20261204/A/native-a-58/source-fixture'
    pin=binding_source_release(version)['modules'][BATCH]
    path=root/version/'python'/pin['path'];raw=path.read_bytes()
    assert sha256_hex(raw)==pin['sha256'] and len(raw)==pin['bytes']
    found=[]
    def visit(code):
        if code.co_qualname==POINT:found.append(code)
        for value in code.co_consts:
            if type(value) is types.CodeType:visit(value)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    assert len(found)==1;offsets=_comparison_offsets(raw,found[0]);assert len(offsets)==1
    instructions=list(dis.get_instructions(found[0]));index=next(i for i,v in enumerate(instructions) if v.offset==offsets[0])
    assert instructions[index-1].opname=='STORE_FAST' and instructions[index-1].argval=='stop_str_in_tail'
    assert stop_site_from_descriptor(stop_site_descriptor(SglangReuseAStopComparisonSite(version,pin['sha256'],
        code_digest(found[0]),offsets,found[0])),version=version).code is None


def test_missing_witness_or_observer_error_never_changes_original_return(tmp_path,monkeypatch):
    site,scope,bound,events,seen,monitor,cls,observer=unit(tmp_path,monkeypatch)
    try:
        observer.binding=lambda *args:None
        assert cls()._check_str_based_finish() is True and events==[]
        def broken(*args):raise ValueError('PRIVATE-OBSERVER-ERROR')
        observer.binding=broken
        assert cls()._check_str_based_finish() is True and events==[]
    finally:monitor.close()
    assert review_stop_events([],None,scopes={})['records']==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_new_asset_and_closed_sealed_parser_keep_comparison_separate_from_source_or_whole_qualification(version,tmp_path,monkeypatch):
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    site,scope,bound,events,seen,monitor,cls,observer=unit(tmp_path,monkeypatch,version)
    try:cls()._check_str_based_finish()
    finally:monitor.close()
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    # Own declared event packet tests parser schema; no actual Linux writer or
    # membership receipt is substituted or labelled as a producer observation.
    events[0]['scope_sha256']=sha256_hex(canonical_json(scope))
    bootstrap,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    assert 'owned_a/sglang_reuse_a_sampling_stop.py' in bootstrap
    code=b'guard_sglang'  # target side has no host package dependency
    assert code not in bootstrap['owned_a/sglang_reuse_a_sampling_stop.py']
    start=dict(schema=SCHEMA,profile=PROFILE,commit=binding_source_release(version)['source_commit'],
        session=receipt['session'],input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=events[0]['context'],producer_authenticated=False)
    rows=[('START',start),('STOP_SITE',stop_site_descriptor(site)),('STOP_COMPARE',events[0]),('END',{'reason':'SEALED'})]
    previous='0'*64;stamp=0;lines=[]
    for seq,(name,payload) in enumerate(rows):
        stamp=max(stamp+1,payload.get('monotonic_ns',0))
        line=canonical_json(dict(seq=seq,event=name,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
        lines.append(line);previous=sha256_hex(line)
    _,summary=parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)
    assert len(summary['stop_comparison_review']['records'])==1
    assert summary['physical_process_binding_verified'] is summary['whole_scope_complete'] is False
    assert 'sampling_current_binding_source_set_incomplete' in summary['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','missing','unexpected'])
def test_original_requested_stop_HMACs_are_compared_without_reading_output_or_promoting_full_stop(version,damage,tmp_path):
    from serving_runtime.gateway.validator import validate_request
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_inputs import prepare_sampling_exposure_phase
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import prepare_strict_sampling_cohort
    from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
    from guard_sglang.native_a.sglang_reuse_a_sampling_stop import compare_requested_stop_literals
    from test_native_a_sampling_live_cohort import setup as prepared_policy
    from test_native_a_sampling_trials import source_files
    base,old_prepared,state,raw,expected,target=prepared_policy(tmp_path,version)
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(base.scope);scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    plan=prepare_sampling_exposure_phase(scope,base.values,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),policy_validator=lambda b:validate_request(canonical_json(b),'application/json',state))
    cohort=prepare_strict_sampling_cohort(plan,prepared,signed_body_registration=True)
    keyraw=private['input-path-req08-key.json'];_,key,_=decode_key(keyraw)
    name='stop-count-length-boundary';stops=plan.body(name)['stop'];rid='2'*64
    digest=sha256_hex(canonical_json(cohort['prepared']['cohort_selection_scopes'][cohort['logical_to_native_case'][name]]))
    events=[dict(scope_sha256=digest,native_request_hmac_sha256=rid,membership_record_sha256='3'*64,
        source_receipt_sha256='4'*64,stop_value_hmac_sha256=stop_fingerprint(key,v),tail_comparison_result=False) for v in stops]
    if damage=='missing':events.pop()
    elif damage=='unexpected':events.append({**events[0],'stop_value_hmac_sha256':'0'*64})
    review=dict(schema='guard-sglang-sampling-trial-native-review/1',cases={name:dict(scope_sha256=digest,
        native_request_hmac_sha256=rid,stop_comparison_candidates=events)})
    result=compare_requested_stop_literals(plan,cohort,name,review,keyraw)
    assert result['all_requested_stops_compared']==(damage=='none')
    assert result['tail_false_comparisons']==len(events) and result['tail_true_comparisons']==0
    assert result['full_stop_decision_verified'] is result['producer_authenticated'] is False
    assert stops[0].encode() not in canonical_json(result) and key not in canonical_json(result)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_engine_bundle_imports_stop_producer_with_no_Guard_engine_or_new_dependency(version,tmp_path):
    import subprocess
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(fixture(version)[0].scope)
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    for name,raw in assets.items():
        path=tmp_path/'private-bundle'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    script='''import sys,importlib.util
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
from owned_a.sglang_reuse_a_sampling_stop import SglangReuseAStopComparisonObserver
from owned_a.sglang_reuse_a_sampling_session import SglangReuseASamplingSession
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    result=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(tmp_path/'private-bundle')],capture_output=True)
    assert result.returncode==0,result.stderr.decode('utf-8')
