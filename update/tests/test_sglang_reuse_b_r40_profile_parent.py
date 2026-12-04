"""CPU EXAMPLE callback lineage; original owned producers and closed parser."""
from copy import deepcopy
import hashlib,json,time
import pytest
from guard.adapters import sglang_supply_recording as parser
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption as analyze
from tests import test_sglang_reuse_b_r39_profile_ownership as owned
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT
from guard.adapters.sglang_initialization_recording import canonical


def pair(tmp_path,monkeypatch,version):
    monotonic=time.perf_counter_ns # One high-resolution monotonic CPU clock, before fixture patches.
    data,state=owned.world(tmp_path,monkeypatch,version)
    observer,getter,model,worker,result,events,header,prepared=data
    # The old single-journal fixture wire has independent seq-based clocks.
    # Capture the two real EXAMPLE callbacks on one monotonic clock instead.
    stamps=list(range(2,2+len(events)));reader_stamps=list(range(2,2+len(state['reader_events'])))
    def emitted(sink,clock):
        def emit(event,payload):sink.append((event,payload));clock.append(monotonic())
        return emit
    observer.emit=emitted(events,stamps);state['reader'].emit=emitted(state['reader_events'],reader_stamps)
    def timed(rows,clock):
        raw=b'';previous='0'*64
        for seq,((event,payload),stamp) in enumerate(zip(rows,[1,*clock,clock[-1]+1],strict=True)):
            line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous})
            raw+=line;previous=hashlib.sha256(line).hexdigest()
        return raw
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    assert runner.load_model() is result and runner.model.forward() is result
    _,summary=parser.parse_recording(timed([('START',header),*events,('END',{'reason':'SEALED'})],stamps),prepared)
    summary['physical_process_binding_verified']=True
    header12=json.loads(recording({'version':version,'supply':{'sup12':state['prepared']}},'sup12',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    monkeypatch.setattr(parser,'release',lambda tag:state['row'])
    _,reader=parser.parse_recording(timed([('START',header12),*state['reader_events'],('END',{'reason':'SEALED'})],reader_stamps),state['prepared'])
    reader['physical_process_binding_verified']=True
    # Collector envelopes are owned EXAMPLE data; source/physical assertions are
    # not an execution of a real collector, engine or installed dependency.
    def bound(slot,summary,digest):
        return {'schema':'guard-bound-candidate-supply-collection/1','environment_ref':{'id':'ENV-EXAMPLE'},
            'target_sha256':'a'*64,'binding_sha256':'c'*64,'packet_sha256':digest,'reader_source_sha256':'d'*64,
            'container_identity_stable':True,'data_origin':'EXAMPLE','runtime_qualified':False,
            'installed_source_comparisons':[{'source_bytes_match':True,'missing':[],'mismatched':[]} for _ in range(2)],
            'bootstrap_asset_comparisons':[{'asset_bytes_match':True,'mount_readonly':True,'private_key_metadata_match':True} for _ in range(2)],
            'projection':{'slot':slot,'action':'read','sealed_observer_files_collected':True,
                'all_current_process_contexts_verified':True,'recordings':[{'sha256':digest,'summary':summary}]}}
    return bound('supconsumption',summary,'b'*64),bound('sup12',reader,'e'*64)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_original_owned_constructor_and_reader_parent_join_is_additive_only(tmp_path,monkeypatch,version,check):
    c,r=pair(tmp_path,monkeypatch,version);before=deepcopy((c,r))
    old=analyze(c,'a'*64,environment_ref=c['environment_ref'],check_id=check)
    new=analyze(c,'a'*64,environment_ref=c['environment_ref'],check_id=check,reader_capture=r)
    proof=new.pop('profile_parent_correspondence');assert new==old and (c,r)==before
    assert proof['joined_constructor_count']==proof['constructor_count']==1 and not proof['gaps']
    fact,=proof['observations'];assert fact['registered_callback_parent_correspondence_observed'] is True
    assert fact['native_reader_effect_verified'] is fact['gpu_completion_verified'] is proof['whole_scope_complete'] is False
    assert fact['profile_hook_context']['owner_scope_reference']==r['projection']['recordings'][0]['summary']['reader_scopes'][0]['profile_owner_scope_hmac_sha256']


@pytest.mark.parametrize('boundary',['target','binding','seal','physical','source','private','context','callback','interval','ambiguous','restoration'])
def test_owned_example_missing_contract_is_not_inferred_by_pid_or_time(tmp_path,monkeypatch,boundary):
    c,r=pair(tmp_path,monkeypatch,'0.5.23');rec=r['projection']['recordings'][0];summary=rec['summary'];scope=summary['reader_scopes'][0]
    if boundary=='target':r['target_sha256']='0'*64
    elif boundary=='binding':r['binding_sha256']='0'*64
    elif boundary=='seal':r['projection']['sealed_observer_files_collected']=False
    elif boundary=='physical':summary['physical_process_binding_verified']=False
    elif boundary=='source':r['installed_source_comparisons'][1]['source_bytes_match']=False
    elif boundary=='private':r['bootstrap_asset_comparisons'][1]['private_key_metadata_match']=False
    elif boundary=='context':summary['context']={**summary['context'],'start_ticks':CONTEXT['start_ticks']+1}
    elif boundary=='callback':scope['profile_owner_scope_hmac_sha256']='0'*64
    elif boundary=='interval':scope['finished_ns']=scope['started_ns']+1
    elif boundary=='ambiguous':summary['reader_scopes'].append(deepcopy(scope))
    elif boundary=='restoration':scope['dispatch']['profile_hook_restored']=False
    if boundary in {'target','binding','seal','physical','source','private'}:
        with pytest.raises(ValueError,match='SGLANG_PROFILE_PARENT_'):
            analyze(c,'a'*64,environment_ref=c['environment_ref'],check_id='SUP-05',reader_capture=r)
    else:
        proof=analyze(c,'a'*64,environment_ref=c['environment_ref'],check_id='SUP-05',reader_capture=r)['profile_parent_correspondence']
        assert not proof['observations'] and proof['gaps'] and proof['whole_scope_complete'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_optional_verified_parent_input_reaches_existing_product_and_keeps_unknown(tmp_path,monkeypatch,version,check):
    from tests.test_sglang_reuse_b_r15_supply_preservation import harness,product,PACK
    from guard.core.run import _normalize
    from guard.judges.rule_table import RuleTableJudge
    from tests.builders import evidence
    from guard.models import Verdict
    transaction=tmp_path/'transaction';transaction.mkdir()
    run,state,_,_=harness(transaction,monkeypatch,check=check,version=version,startup='valid',consumption='valid')
    source=tmp_path/'source';source.mkdir();c,r=pair(source,monkeypatch,version)
    original_collect=product.collect
    def collected(*args,**kwargs):
        result=original_collect(*args,**kwargs)
        if result['schema']=='guard-bound-candidate-supply-collection/1':
            for key in ('environment_ref','target_sha256','binding_sha256'):
                c[key]=r[key]=result[key]
            return c
        return result
    monkeypatch.setattr(product,'collect',collected)
    original_supplemental=product.KubernetesSupplyInputSnapshotExecutor._supplemental
    def supplemented(self,transport,target,strategy,**kwargs):
        # EXAMPLE of the main campaign connection; B does not read a new remote
        # session automatically or replace source/target/permission verification.
        if kwargs['component']=='consumption':
            original=strategy['startup_inputs']['analyze_consumption']
            strategy['startup_inputs']['analyze_consumption']=lambda captured,target:original(captured,target,reader_capture=r)
        return original_supplemental(self,transport,target,strategy,**kwargs)
    monkeypatch.setattr(product.KubernetesSupplyInputSnapshotExecutor,'_supplemental',supplemented)
    draft,document=run();consumed=document['observation']['source_consumption']
    assert consumed['profile_parent_correspondence']['joined_constructor_count']==1
    normalized=_normalize(PACK.checks[check],draft)['observations']
    assert normalized['supply_boot_sessions']['value'][0]['observation']['source_consumption']==consumed
    result=RuleTableJudge().judge(PACK.checks[check],evidence(check_id=check,observations=normalized),PACK.checks[check].judge.params,{})
    assert result.verdicts['security']==Verdict.UNKNOWN
    assert draft.observations['supply_boot_complete'].value is False
