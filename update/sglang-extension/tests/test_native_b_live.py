"""SGLang-only source/asset/target/transport gates over EXAMPLE sensor data."""
from copy import deepcopy
import json
import subprocess
import sys

import pytest

from guard_sglang.native_b import live,initialization,supply
from guard_sglang.native_c.asset_sources import asset_bytes
from test_native_b_collection import template,packet
from test_native_b_initialization import produce,wire

ENV={'id':'ENV-EXAMPLE','kind':'ENV','revision':1,'sha256':'a'*64}


def asset_template():
    return asset_bytes('assets/sglang_profiler_asset_inventory_v1.py.txt')


def world(tmp_path,monkeypatch,version,*,fail=False):
    receipt,events,_=produce(tmp_path,monkeypatch,version,fail=fail)
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    profile=recipe['source_inventory']['source_profile']
    source={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
        'sources':[{'path':p,'size':m['size'],'sha256':m['sha256'],'status':'READ'} for p,m in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    assets={'schema':live.ASSET_SCHEMA,'assets':{name:{**meta,'mount_readonly':True}
        for name,meta in recipe['expected']['expected_assets'].items()},'mountinfo_sha256':'d'*64,'producer_authenticated':False}
    envelope={'schema':'guard-sglang-live-native-envelope/1','environment_ref':ENV,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':deepcopy(source),'source_after':deepcopy(source),
        'assets_before':deepcopy(assets),'assets_after':deepcopy(assets),'packet':packet(receipt,wire(receipt,events)),
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return recipe,envelope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_recipe_and_final_checks_preserve_candidate_qualification(tmp_path,monkeypatch,version):
    recipe,envelope=world(tmp_path,monkeypatch,version)
    pre=recipe['preflight'](envelope['source_before'],envelope['assets_before'],'c'*64)
    assert pre['may_read_recordings'] and not pre['producer_authenticated']
    result=recipe['project'](envelope)
    assert result['collection_usable'] and result['projection']['current_target_and_assets_verified']
    assert result['data_origin']=='EXAMPLE'
    assert result['producer_authenticated'] is result['runtime_qualified'] is result['gpu_execution'] is result['whole_scope_complete'] is False
    compile(recipe['asset_inventory']['reader_source'],'EXAMPLE-frozen-asset-reader','exec')
    compile(recipe['source_inventory']['reader_source'],'EXAMPLE-fixed-source-reader','exec')


@pytest.mark.parametrize('damage,gap',[
    ('before_source','before_source_bytes_mismatch'),('after_source','after_source_bytes_mismatch'),
    ('before_asset','before_assets_or_mount_mismatch'),('after_mount','after_assets_or_mount_mismatch'),
    ('mount_namespace','asset_mount_namespace_changed'),('target','after_target_binding_mismatch'),
    ('transport','native_transport_capture_incomplete'),('cleanup','native_transport_cleanup_unverified'),
    ('process','native_current_process_context_unverified'),('packet','native_recording_packet_unverified')])
def test_independent_facts_survive_explicit_unqualified_failure(tmp_path,monkeypatch,damage,gap):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23')
    if damage in ('before_source','after_source'):envelope['source_'+damage.split('_')[0]]['sources'][0]['sha256']='0'*64
    elif damage=='before_asset':next(iter(envelope['assets_before']['assets'].values()))['sha256']='0'*64
    elif damage=='after_mount':next(iter(envelope['assets_after']['assets'].values()))['mount_readonly']=False
    elif damage=='mount_namespace':envelope['assets_after']['mountinfo_sha256']='0'*64
    elif damage=='target':envelope['binding_after_sha256']='0'*64
    elif damage=='transport':envelope['transport_report']['collection_gap']=True
    elif damage=='cleanup':envelope['transport_report']['cleanup_errors']=['EXAMPLE_owned_cleanup_unverified']
    elif damage=='process':envelope['packet']['files'][0]['context_after']=None
    else:envelope['packet']['sealed_marker_verified']=False
    result=recipe['project'](envelope)
    assert not result['collection_usable'] and gap in result['collection_gaps']
    assert result['source_assessments'] # Scoped source/asset observations are retained.
    if result['projection'] is not None:
        assert not result['projection']['current_target_and_assets_verified']
        assert result['projection']['recordings']
    assert result['whole_scope_complete'] is False


@pytest.mark.parametrize('damage',['environment','receipt','reader','source_reader','asset_reader'])
def test_scope_or_executed_recipe_mismatch_is_rejected(tmp_path,monkeypatch,damage):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.22')
    key={'environment':'environment_ref','receipt':'receipt_sha256','reader':'reader_source_sha256',
        'source_reader':'source_inventory_reader_sha256','asset_reader':'asset_inventory_reader_sha256'}[damage]
    envelope[key]={} if damage=='environment' else '0'*64
    with pytest.raises(ValueError,match='LIVE_ENVELOPE_SCOPE_INVALID'):recipe['project'](envelope)


def test_real_stdlib_source_reader_unavailable_output_is_not_relabelled_as_installed(tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23')
    result=subprocess.run([sys.executable,'-I','-S','-c',recipe['source_inventory']['reader_source']],
        capture_output=True,check=True,timeout=30)
    source=json.loads(result.stdout)
    pre=recipe['preflight'](source,envelope['assets_before'],'c'*64)
    if source.get('diagnostics') or source.get('packages',{}).get('sglang')!=['0.5.23']:
        assert not pre['may_read_recordings'] and 'before_source_inventory_unverified' in pre['gaps']
    assert pre['producer_authenticated'] is pre['whole_scope_complete'] is False


def test_candidate_factory_refuses_measured_origin_and_changed_asset_reader():
    receipt=initialization.prepare_initialization_session('0.5.23')[2]
    kwargs=dict(reader_template=template(),asset_inventory_template=asset_template(),environment_ref=ENV,
        target_sha256='b'*64,binding_sha256='c'*64)
    with pytest.raises(ValueError,match='ORIGIN_UNQUALIFIED'):
        live.live_capture_contract(receipt,**kwargs,data_origin='MEASURED')
    kwargs['asset_inventory_template']+=b'\n'
    with pytest.raises(ValueError,match='ASSET_READER_UNVERIFIED'):
        live.live_capture_contract(receipt,**kwargs)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup07','sup12','supconsumption'])
def test_each_actual_supply_slot_reuses_its_own_exact_source_and_asset_recipe(version,slot):
    receipt=supply.prepare_supply_session(version,slot)[2]
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64)
    assert recipe['frame']['component']==slot
    assert recipe['source_inventory']['source_profile']['sources']==recipe['frame']['required_installed_sources']
    assert recipe['expected']['expected_assets']=={**receipt['assets'],**receipt['private_files']}
    assert recipe['expected']['data_origin']=='DECLARED'
    compile(recipe['source_inventory']['reader_source'],'fixed-supply-source-reader','exec')
    compile(recipe['asset_inventory']['reader_source'],'fixed-supply-asset-reader','exec')
