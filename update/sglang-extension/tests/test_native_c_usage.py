"""Private tracing/socket metadata ABI, not sender/delivery qualification."""
import base64
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c import sglang_combined_preparation as combined
from guard_sglang.native_c import sglang_response_recording as wire
from guard_sglang.native_c import sglang_usage_network_sensor as sensor
from guard_sglang.native_c import sglang_usage_network_collection as collection
from guard_sglang.native_c.sglang_usage_network_sources import source_profile
from guard_sglang.native_c.usage_review import review_saved_usage
from tests.builders import environment

CTX={'pid':1234,'start_ticks':11,'uid':1000,'pid_namespace':22,'time_namespace':33,
    'boot_sha256':'b'*64,'time_offsets_sha256':'c'*64}


def inputs(version,slot):
    _,_,prepared=combined.candidate_session(version,include_usage_network=True)
    selected=prepared['usage_network'][slot];settings,key=sensor.session_paths(slot)
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':source_profile(version)['source_commit'],
        'session':selected['session'],'settings_sha256':selected['assets'][settings.rsplit('/',1)[-1]]['sha256'],
        'sensor_sha256':selected['assets']['guard_usage_network_sensor.py']['sha256'],
        'context':CTX,'producer_authenticated':False,'slot':slot,
        'key_sha256':selected['private_files'][key]['sha256'],'catalog_sha256':sensor.CATALOG_SHA256}
    events=[('START',header),('MODULE',{'module':sensor.TRACE,'verified':True,
        'source_sha256':source_profile(version)['sources'][sensor.TRACE.replace('.','/')+'.py']['sha256'],
        'code_sha256':'d'*64}),('SG_USAGE_MODULE_STATE',{'source_verified':True,'state':{
            'opentelemetry_imported':True,'opentelemetry_initialized':False,'tracer_present':False,
            'owner_tracing_enabled':None}}),('END',{'reason':'SEALED'})]
    previous='0'*64;lines=[]
    for seq,(event,payload) in enumerate(events):
        line=wire.canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':seq+1,
            'previous_sha256':previous});lines.append(line);previous=sha256_hex(line)
    raw=b''.join(lines)
    packet={'schema':collection.SCHEMA,'session':selected['session'],'settings_sha256':header['settings_sha256'],
        'action':'seal','sealed_marker_verified':True,'directory_identity':[1,2,1000,0o40700,4096,1,1],
        'reader_context':{**CTX,'pid':9999,'start_ticks':100},'started_ns':0,'finished_ns':20000,
        'files':[{'name':'pid-1234-11.jsonl','sha256':sha256_hex(raw),'bytes':len(raw),
            'identity':[1,3,1000,0o100600,len(raw),2,2],'wire_b64':base64.b64encode(raw).decode(),
            'context_before':deepcopy(CTX),'context_after':deepcopy(CTX),
            'same_executable_before':True,'same_executable_after':True}],'producer_authenticated':False}
    return prepared,packet


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['obs04','obs05','plt07'])
def test_saved_trace_settings_or_no_socket_events_never_prove_usage_disabled_or_report_receipt(tmp_path,version,slot):
    prepared,packet=inputs(version,slot)
    p=tmp_path/'prepared.json';raw=canonical_json(prepared);p.write_bytes(raw)
    q=tmp_path/'packet.json';packet_raw=canonical_json(packet);q.write_bytes(packet_raw)
    result=review_saved_usage(str(p),sha256_hex(raw),str(q),sha256_hex(packet_raw),
        env=environment(engine={'name':'sglang','version':version}),slot=slot)
    assert result['collection']['sealed_observer_files_collected']
    assert result['collection']['all_current_process_contexts_verified']
    assert not result['actual_sender_verified'] and not result['independent_sink_receipt_verified']
    assert result['observations']['usage_send_sensor_available']=={'value':False,'collected':True}
    for key in ('usage_new_local_reports','usage_sink_receipts','usage_effective_settings','egress_scope_complete'):
        assert result['observations'][key]=={'value':None,'collected':False}
    assert not result['whole_check_verified'] and not result['new_network_operation']


@pytest.mark.parametrize('change',['wrong-pin','unsealed','wrong-slot','wrong-version','raw-field'])
def test_original_or_scope_mismatch_is_not_absence_evidence(tmp_path,change):
    prepared,packet=inputs('0.5.23','obs04');slot='obs04';version='0.5.23'
    if change=='unsealed':packet['sealed_marker_verified']=False
    elif change=='wrong-slot':slot='obs05'
    elif change=='wrong-version':version='0.5.22'
    elif change=='raw-field':packet['files'][0]['payload']='EXAMPLE-never-accepted'
    p=tmp_path/'prepared.json';raw=canonical_json(prepared);p.write_bytes(raw)
    q=tmp_path/'packet.json';packet_raw=canonical_json(packet);q.write_bytes(packet_raw)
    pin='0'*64 if change=='wrong-pin' else sha256_hex(packet_raw)
    with pytest.raises(ValueError):review_saved_usage(str(p),sha256_hex(raw),str(q),pin,
        env=environment(engine={'name':'sglang','version':version}),slot=slot)


@pytest.mark.parametrize('missing',['prepared','packet'])
def test_missing_original_hash_is_not_optional(tmp_path,missing):
    with pytest.raises(ValueError,match='PIN_REQUIRED'):
        review_saved_usage('unused',None if missing=='prepared' else 'a'*64,
            'unused',None if missing=='packet' else 'b'*64,
            env=environment(engine={'name':'sglang','version':'0.5.23'}),slot='obs04')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('cid,slot',[('OBS-04','obs04'),('OBS-05','obs05'),('PLT-07','plt07')])
def test_real_EvidenceDraft_retains_exact_metadata_and_uncollected_required_fields(tmp_path,version,cid,slot):
    from pathlib import Path
    import guard
    from guard.models import load_pack
    from guard_sglang.native_c.usage_review import SavedUsageExecutor,usage_factory
    prepared,packet=inputs(version,slot);p=tmp_path/'prepared.json';raw=canonical_json(prepared);p.write_bytes(raw)
    q=tmp_path/'packet.json';packet_raw=canonical_json(packet);q.write_bytes(packet_raw)
    cfg={'profile':SavedUsageExecutor.profile,'prepared':str(p),'prepared_sha256':sha256_hex(raw),
        'packet':str(q),'packet_sha256':sha256_hex(packet_raw),'slot':slot}
    check=load_pack(Path(guard.__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks[cid]
    executor=usage_factory({'usage_recordings':cfg})
    draft=executor.run(check,environment(engine={'name':'sglang','version':version}),
        {'usage_allowed':cid=='OBS-05'},None,tmp_path/'attempt')
    assert draft.status.value=='COMPLETED' and draft.data_origin.value=='EXAMPLE'
    assert not draft.normal_control.attempted and all(not x.attempted for x in draft.challenges)
    assert len(draft.artifacts)==3 and draft.artifacts[0].path.read_bytes()==raw
    assert not draft.config['source_target_binding_verified'] and not draft.config['new_network_operation']
    if cid.startswith('OBS'):
        assert draft.observations['usage_policy_forbidden'].value==(cid=='OBS-04')
        assert not draft.observations['usage_sink_receipts'].collected
        assert not draft.observations['usage_send_sensor_available'].value
    else:assert all(not v.collected for v in draft.observations.values())
