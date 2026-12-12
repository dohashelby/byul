"""Real local Linux producer -> strict original wire parser -> new consumer.

All fixtures are EXAMPLE modules on the owned machine, not installed engine,
Transformers/Jinja or GPU. Actual field qualification is not asserted.
"""
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import pytest
from guard_sglang.native_b import supply,recording,sensor,renderer_consumption as consumer
from test_native_b_live import ENV


def world(monkeypatch,version):
    path = Path(__file__).with_name("fixtures") / "renderer-wire" / (version + ".json")
    fixture=json.loads(path.read_text(encoding='utf8'));raw=base64.b64decode(fixture['wire_b64'],validate=True)
    assert hashlib.sha256(raw).hexdigest()==fixture['wire_sha256']
    supply.validate_supply_receipt(fixture['receipt'])
    monkeypatch.setattr(recording,'release',lambda v:deepcopy(fixture['fixture_profile']))
    _,summary=recording.parse_recording(raw,fixture['receipt']);summary['physical_process_binding_verified']=True
    capture={'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'collection_usable':True,'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'source_assessments':[{'engine_version':version} for _ in range(2)],'projection':{'component':'supconsumption',
            'current_target_and_assets_verified':True,'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':fixture['wire_sha256']}],'gaps':summary['gaps']}}
    return fixture,capture,raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_local_optional_probe_source_body_and_selected_template_reach_consumer(monkeypatch,version):
    fixture,capture,_=world(monkeypatch,version)
    result=consumer.analyze_renderer_consumption(capture,environment_ref=ENV,target_sha256='b'*64,
        expected_renderer_source_sha256=fixture['renderer_source_sha256'])
    assert len(result['observations'])==2
    normal,foreign=result['observations']
    assert normal['same_call_selected_renderer_source_and_body_observed'] and normal['same_call_selected_template_and_renderer_observed']
    assert normal['renderer_calls']==normal['renderer_returns']==1
    assert not foreign['same_call_selected_renderer_source_and_body_observed'] and foreign['renderer_calls']==0
    assert not normal['actual_request_correspondence_verified'] and not normal['sandbox_dependency_or_policy_verified']
    assert not result['whole_scope_complete'] and 'EXAMPLE-rendered' not in repr(result)


@pytest.mark.parametrize('damage',['extra-private','effect','source','clock','context','body'])
def test_optional_metadata_retains_exact_privacy_clock_source_and_body_boundaries(monkeypatch,damage):
    fixture,capture,_=world(monkeypatch,'0.5.23');summary=capture['projection']['recordings'][0]['summary']
    call=summary['consumption_calls'][0];value=call['renderer_provenance']
    if damage=='extra-private':value['prompt']='EXAMPLE-private'
    elif damage=='effect':value['sandbox_dependency_or_policy_verified']=True
    elif damage=='source':value['source_sha256']='0'*64
    elif damage=='clock':value['finished_ns']=call['finished_ns']+1
    elif damage=='context':value['context_after']['pid']+=1
    else:call['renderer_body_code_sha256']='0'*64
    if damage=='body':
        result=consumer.analyze_renderer_consumption(capture,environment_ref=ENV,target_sha256='b'*64,
            expected_renderer_source_sha256=fixture['renderer_source_sha256'])
        assert not result['observations'][0]['same_call_selected_renderer_source_and_body_observed']
    else:
        with pytest.raises(ValueError,match='PROVENANCE_PACKET_UNVERIFIED'):
            consumer.analyze_renderer_consumption(capture,environment_ref=ENV,target_sha256='b'*64,
                expected_renderer_source_sha256=fixture['renderer_source_sha256'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_archived_1364_sensor_receipts_keep_exact_old_asset_set_and_bytes(version):
    old=supply._assets(version,'supconsumption','0'*32,sensor_sha256=supply.PINS['sglang_supply_sensor_1364b0ba2ef0.py.txt'])
    assert 'guard_renderer_provenance.py' not in old and hashlib.sha256(old['guard_supply_sensor.py']).hexdigest()==supply.PINS['sglang_supply_sensor_1364b0ba2ef0.py.txt']
    private={'supconsumption-supply-key.json':{'bytes':160,'sha256':'a'*64}}
    receipt=supply._receipt(version,'supconsumption','0'*32,old,private)
    assert supply.validate_supply_receipt(receipt)==old


def test_missing_approval_unknown_slot_and_modified_capability_are_not_an_install_default(monkeypatch):
    fixture,capture,_=world(monkeypatch,'0.5.23')
    with pytest.raises(ValueError,match='APPROVAL_MISSING'):
        consumer.analyze_renderer_consumption(capture,environment_ref=ENV,target_sha256='b'*64,expected_renderer_source_sha256=None)
    with pytest.raises(ValueError,match='PROBE_UNVERIFIED'):
        sensor.sglang_reuse_b_renderer_probe(object(),sensor.RENDERER_PROBE_SHA256,'a'*64,None,None)


def test_actual_recording_error_does_not_get_the_foreign_callback_scope_exception(monkeypatch):
    fixture,capture,_=world(monkeypatch,'0.5.23')
    capture['projection']['recordings'][0]['summary']['gaps'].append('supply_consumption_call_end_unobserved')
    result=consumer.analyze_renderer_consumption(capture,environment_ref=ENV,target_sha256='b'*64,
        expected_renderer_source_sha256=fixture['renderer_source_sha256'])
    assert not result['observations'] and 'renderer_recording_source_or_physical_binding_unverified' in result['missing']


def test_new_metadata_cannot_be_relabelled_under_an_old_sensor_receipt(monkeypatch):
    fixture,_,raw=world(monkeypatch,'0.5.23');prepared=fixture['receipt']
    old_assets=supply._assets(prepared['version'],prepared['slot'],prepared['session'],
        sensor_sha256=supply.PINS['sglang_supply_sensor_1364b0ba2ef0.py.txt'])
    old=supply._receipt(prepared['version'],prepared['slot'],prepared['session'],old_assets,prepared['private_files'])
    rows=[json.loads(line) for line in raw.splitlines()];rows[0]['payload']['sensor_sha256']=old['assets']['guard_supply_sensor.py']['sha256']
    wire=b'';previous='0'*64
    for row in rows:
        row['previous_sha256']=previous;line=recording.canonical(row);wire+=line;previous=hashlib.sha256(line).hexdigest()
    with pytest.raises(ValueError,match='CONSUMPTION_INVALID'):recording.parse_recording(wire,old)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup07','sup12','supconsumption'])
def test_renderer_asset_scope_does_not_enable_a_probe_or_add_other_slot_dependencies(version,slot):
    assets,_,receipt=supply.prepare_supply_session(version,slot)
    assert ('guard_renderer_provenance.py' in assets)==(slot=='supconsumption')
    assert supply.validate_supply_receipt(receipt)==assets
    assert sensor.sglang_reuse_b_renderer_probe(None,None,None,None,None) is None


def test_source_file_pin_alone_cannot_accept_a_modified_capability_function():
    import types
    from guard_sglang.native_b import renderer_provenance
    raw=Path(renderer_provenance.__file__).read_bytes()
    module=types.ModuleType('_EXAMPLE_loaded_probe');module.__file__=renderer_provenance.__file__
    exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
    base=types.ModuleType('_EXAMPLE_base');exec(compile(supply.lifecycle_base(),'guard_lifecycle_base.py','exec'),vars(base))
    helper=types.SimpleNamespace(_dependency=lambda path,digest:raw)
    # Own module fixture only. The on-disk source still has the expected hash.
    module.inspect_selected_renderer=lambda *args,**kwargs:None
    with pytest.raises(ValueError,match='PROBE_CODE_UNVERIFIED'):
        sensor.sglang_reuse_b_renderer_probe(module,sensor.RENDERER_PROBE_SHA256,'a'*64,helper,base)
    with pytest.raises(ValueError,match='PROBE_SLOT_INVALID'):
        sensor.configure(None,None,None,None,'sup12',renderer_probe_module=module)
