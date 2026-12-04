"""Original CPU EXAMPLE constructor beside separately unobserved forwards."""
import hashlib,json,sys,time
from copy import deepcopy
import pytest
from guard.adapters import sglang_supply_recording as parser
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption as analyze
from guard.adapters.sglang_initialization_recording import canonical
from tests import test_sglang_reuse_b_r39_profile_ownership as owned
from tests import test_sglang_reuse_b_r41_parent_receipt as receipt
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT


def pair(tmp_path,monkeypatch,version):
    clock=time.perf_counter_ns
    data,state=owned.world(tmp_path,monkeypatch,version)
    observer,getter,model,worker,result,events,header,prepared=data
    stamps=list(range(2,2+len(events)));rstamps=list(range(2,2+len(state['reader_events'])))
    def emitted(sink,times):
        def emit(event,payload):sink.append((event,payload));times.append(clock())
        return emit
    observer.emit=emitted(events,stamps);state['reader'].emit=emitted(state['reader_events'],rstamps)
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    assert runner.load_model() is result and runner.model.forward() is result
    previous=sys.getprofile()
    def unrelated(frame,event,arg):pass
    try:
        sys.setprofile(unrelated)
        assert runner.model.forward() is result and runner.model.forward() is result and sys.getprofile() is unrelated
    finally:sys.setprofile(previous)
    def timed(rows,times):
        raw=b'';previous='0'*64
        for seq,((event,payload),stamp) in enumerate(zip(rows,[1,*times,times[-1]+1],strict=True)):
            line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous})
            raw+=line;previous=hashlib.sha256(line).hexdigest()
        return raw
    _,summary=parser.parse_recording(timed([('START',header),*events,('END',{'reason':'SEALED'})],stamps),prepared)
    summary['physical_process_binding_verified']=True
    header12=json.loads(recording({'version':version,'supply':{'sup12':state['prepared']}},'sup12',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    monkeypatch.setattr(parser,'release',lambda tag:state['row'])
    _,reader=parser.parse_recording(timed([('START',header12),*state['reader_events'],('END',{'reason':'SEALED'})],rstamps),state['prepared'])
    reader['physical_process_binding_verified']=True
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
def test_closed_constructor_is_distinct_from_two_foreign_forward_calls(tmp_path,monkeypatch,version,check):
    c,r=pair(tmp_path,monkeypatch,version);saved=deepcopy((c,r))
    value=analyze(c,'a'*64,environment_ref=c['environment_ref'],check_id=check,reader_capture=r)
    proof=value['profile_parent_correspondence']
    assert proof['constructor_count']==proof['joined_constructor_count']==1 and not proof['gaps']
    assert len(proof['unobserved_consumption_calls'])==2
    assert proof['process_coverage_gaps']==['supply_consumption_profile_hook_unavailable']
    assert 'supply_consumption_profile_hook_unavailable' in value['gaps']
    assert all(row['may_exclude_from_required_scope'] is row['actual_body_execution_observed'] is False for row in proof['unobserved_consumption_calls'])
    if check=='SUP-09':assert value['normal_correspondence']['normal_forward_call_count']==1
    assert proof['whole_scope_complete'] is value['whole_scope_complete'] is False and (c,r)==saved


@pytest.mark.parametrize('boundary',['record-error','unknown-gap','source','install','constructor-hook','constructor-replaced','forward-preservation','reader-error'])
def test_independent_constructor_still_requires_record_and_callback_integrity(tmp_path,monkeypatch,boundary):
    c,r=pair(tmp_path,monkeypatch,'0.5.23');s=c['projection']['recordings'][0]['summary']
    ctor=next(x for x in s['consumption_calls'] if x['point'].endswith('Generation.__init__'))
    foreign=next(x for x in s['consumption_calls'] if not x['profile_hook_installed'])
    if boundary=='record-error':s['gaps'].append('supply_consumption_return_unobserved')
    elif boundary=='unknown-gap':s['gaps'].append('EXAMPLE_UNKNOWN_GAP')
    elif boundary=='source':s['source_modules_rejected'].append('EXAMPLE-rejected')
    elif boundary=='install':s['observer_installations']['EXAMPLE-not-installed']=False
    elif boundary=='constructor-hook':ctor['profile_hook_installed']=False
    elif boundary=='constructor-replaced':ctor['profile_hook_restored']=False
    elif boundary=='forward-preservation':foreign['profile_hook_context']['previous_callback_preserved']=False
    elif boundary=='reader-error':r['projection']['recordings'][0]['summary']['gaps'].append('supply_reader_dispatch_hook_replaced')
    proof=analyze(c,'a'*64,environment_ref=c['environment_ref'],check_id='SUP-05',reader_capture=r)['profile_parent_correspondence']
    assert not proof['observations'] and proof['gaps'] and proof['whole_scope_complete'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_partial_normal_constructor_reaches_real_receiver_without_scope_promotion(tmp_path,monkeypatch,version,check):
    monkeypatch.setattr(receipt,'pair',pair)
    receipt.test_actual_cpu_parent_reader_is_received_by_product_without_analysis_stub(tmp_path,monkeypatch,version,check)
    artifact,=tmp_path.rglob('supply_input_snapshot.json');doc=json.loads(artifact.read_bytes());value=doc['observation']['source_consumption']
    assert value['profile_parent_correspondence']['joined_constructor_count']==1
    assert len(value['profile_parent_correspondence']['unobserved_consumption_calls'])==2
    assert 'supply_consumption_profile_hook_unavailable' in doc['missing']
