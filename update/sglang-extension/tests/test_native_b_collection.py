"""Real EXAMPLE observer wire -> sealed reader ABI -> native projection."""
import base64
from copy import deepcopy
import hashlib
import stat

import pytest

from guard.models import canonical_json
from guard_sglang.native_b import collection,initialization,supply,sensor
from guard_sglang.native_c.asset_sources import asset_bytes
from test_native_b_initialization import produce,wire,CONTEXT


def template():
    return asset_bytes('assets/sglang_profiler_recording_reader_v1.py.txt')


def packet(receipt,raw,component='stages'):
    name=f"pid-{CONTEXT['pid']}-{CONTEXT['start_ticks']}.jsonl"
    setting='initialization-settings.json' if component=='stages' else component+'-supply-settings.json'
    return {'schema':'guard-sglang-initialization-recording-capture/1' if component=='stages' else 'guard-sglang-supply-recording-capture/1',
        'session':receipt['session'],'settings_sha256':receipt['assets'][setting]['sha256'],'action':'read',
        'sealed_marker_verified':True,'directory_identity':[1,2,1000,stat.S_IFDIR|0o700,0,1,1],
        'reader_context':{**CONTEXT,'pid':99,'start_ticks':2},'started_ns':10000,'finished_ns':20000,
        'files':[{'name':name,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),
            'identity':[1,3,1000,stat.S_IFREG|0o600,len(raw),1,1],'wire_b64':base64.b64encode(raw).decode(),
            'context_before':deepcopy(CONTEXT),'context_after':deepcopy(CONTEXT),
            'same_executable_before':True,'same_executable_after':True}],
        'producer_authenticated':False}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_observer_wire_reaches_session_process_comparison_without_target_authentication(tmp_path,monkeypatch,version):
    receipt,events,_=produce(tmp_path,monkeypatch,version)
    raw=wire(receipt,events);strategy=collection.recording_capture_contract(receipt,reader_template=template())
    projection=strategy['project'](packet(receipt,raw))
    assert projection['all_current_process_contexts_verified'] and not projection['gaps']
    assert projection['recordings'][0]['summary']['memory_query_observations']['summaries'][0]['calls']==3
    assert projection['current_target_and_assets_verified'] is projection['producer_authenticated'] is projection['whole_scope_complete'] is False
    assert strategy['reader_source_sha256']==hashlib.sha256(strategy['reader_source'].encode()).hexdigest()
    assert strategy['required_installed_sources'] and '__GUARD_SESSION__' not in strategy['reader_source']
    compile(strategy['reader_source'],'EXAMPLE-pinned-reader','exec')


@pytest.mark.parametrize('damage',['seal','directory_mode','owner','file_mode','file_size','file_hash','file_b64',
    'file_name','duplicate_file','cutoff','context_type','authenticated','action_type'])
def test_capture_framing_and_identity_boundaries_reject_instead_of_sanitizing(tmp_path,monkeypatch,damage):
    receipt,events,_=produce(tmp_path,monkeypatch,'0.5.23');p=packet(receipt,wire(receipt,events));f=p['files'][0]
    if damage=='seal':p['sealed_marker_verified']=False
    elif damage=='directory_mode':p['directory_identity'][3]|=0o070
    elif damage=='owner':p['directory_identity'][2]=1001
    elif damage=='file_mode':f['identity'][3]|=0o040
    elif damage=='file_size':f['identity'][4]+=1
    elif damage=='file_hash':f['sha256']='0'*64
    elif damage=='file_b64':f['wire_b64']='?'
    elif damage=='file_name':f['name']='pid-13-1.jsonl'
    elif damage=='duplicate_file':p['files'].append(deepcopy(f))
    elif damage=='cutoff':p['finished_ns']=p['started_ns']=0
    elif damage=='context_type':f['context_before']['pid']=True
    elif damage=='authenticated':p['producer_authenticated']=True
    else:p['action']=[]
    with pytest.raises(ValueError,match='SGLANG_NATIVE_CAPTURE'):
        collection.project_recording_capture(p,receipt=receipt)


@pytest.mark.parametrize('damage',['executable','missing_context','different_clock','reader_is_actor'])
def test_unverified_current_process_is_kept_with_a_gap_not_exempted(tmp_path,monkeypatch,damage):
    receipt,events,_=produce(tmp_path,monkeypatch,'0.5.22');p=packet(receipt,wire(receipt,events))
    if damage=='executable':p['files'][0]['same_executable_after']=False
    elif damage=='missing_context':p['files'][0]['context_after']=None
    elif damage=='different_clock':p['reader_context']['time_offsets_sha256']='0'*64
    else:p['reader_context']=deepcopy(CONTEXT)
    result=collection.project_recording_capture(p,receipt=receipt)
    assert len(result['recordings'])==1 and not result['all_current_process_contexts_verified']
    assert 'current_process_context_unverified' in result['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup07','sup12','supconsumption'])
def test_each_existing_supply_slot_uses_its_own_receipt_and_unmodified_reader(version,slot):
    _,_,receipt=supply.prepare_supply_session(version,slot)
    contract=collection.recording_capture_contract(receipt,reader_template=template())
    assert contract['component']==slot and contract['required_private_files']==receipt['private_files']
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':supply.release(version)['source_commit'],
        'session':receipt['session'],'settings_sha256':receipt['assets'][slot+'-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':CONTEXT,
        'producer_authenticated':False,'supply_slot':slot,'key_sha256':receipt['private_files'][slot+'-supply-key.json']['sha256'],
        'catalog_sha256':sensor.CATALOG_SHA256}
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate([('START',header),('END',{'reason':'SEALED'})]):
        line=canonical_json({'seq':seq,'event':event,'monotonic_ns':1000+seq,'previous_sha256':previous,'payload':payload})+b'\n'
        raw+=line;previous=hashlib.sha256(line).hexdigest()
    result=contract['project'](packet(receipt,raw,slot))
    assert result['all_current_process_contexts_verified'] and result['gaps']
    assert result['whole_scope_complete'] is False # Empty actor is never an exemption.


def test_changed_reader_and_unhashable_action_are_clean_rejections():
    _,_,receipt=initialization.prepare_initialization_session('0.5.23')
    with pytest.raises(ValueError,match='READER_SOURCE_UNVERIFIED'):
        collection.recording_capture_contract(receipt,reader_template=template()+b'\n')
    with pytest.raises(ValueError,match='ACTION_INVALID'):
        collection.recording_capture_contract(receipt,reader_template=template(),action=[])


@pytest.mark.parametrize('bad_module',[[],{},True,None])
def test_untrusted_module_shape_is_a_clean_source_rejection(bad_module):
    from guard_sglang.native_b import recording
    _,_,receipt=supply.prepare_supply_session('0.5.23','sup12')
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':supply.release('0.5.23')['source_commit'],
        'session':receipt['session'],'settings_sha256':receipt['assets']['sup12-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':CONTEXT,
        'producer_authenticated':False,'supply_slot':'sup12','key_sha256':receipt['private_files']['sup12-supply-key.json']['sha256'],
        'catalog_sha256':sensor.CATALOG_SHA256}
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate([('START',header),('MODULE',{'module':bad_module,'verified':False}),('END',{'reason':'SEALED'})]):
        line=canonical_json({'seq':seq,'event':event,'monotonic_ns':1000+seq,'previous_sha256':previous,'payload':payload})+b'\n'
        raw+=line;previous=hashlib.sha256(line).hexdigest()
    with pytest.raises(ValueError,match='SGLANG_SUPPLY_MODULE_INVALID'):
        recording.parse_recording(raw,receipt)
