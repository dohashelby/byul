"""Harmless inputs/strict wire, never a substitute native parser or GPU test."""
from copy import deepcopy
import json
import os
import struct
import types
import pytest
from guard_sglang.native_b import reader_trials as reader,reader_trial_analysis as host
from test_native_b_initialization import CONTEXT
from test_native_b_live import ENV


def config(version='0.5.23'):
    return reader.prepare_trial_input(version=version,session='1'*32,environment_ref=ENV,target_sha256='b'*64,
        binding_sha256='c'*64,attempt_sha256='d'*64,extension_sha256='e'*64,package_version='0.5.3',
        supply_allowed_readers=[reader.READER],input_kind='EXAMPLE')


def packet(c):
    """Typed consumer fixture only; not native trial evidence."""
    p={k:deepcopy(c[k]) for k in ('version','session','environment_ref','target_sha256','binding_sha256','attempt_sha256','input_kind','reader','extension_sha256','package_version')}
    p.update(schema='guard-sglang-native-reader-header-trial/2',started_ns=1,finished_ns=2,reader_policy_value=reader.approved_policy_reader(c),
        context_before=dict(CONTEXT),context_after=dict(CONTEXT),package_version_scope='already_loaded_python_module_attribute',
        source_file_identity=[1,2,0o100644,0,0,100,1,1,1],stage='complete',gap=None,
        EXAMPLE_private_parent_override=False,normal_header_processed=True,native_format_object_and_corrupt_controls_complete=True,
        actual_model_consumption_verified=False,fallback_selection_verified=False,
        independent_file_network_code_side_effects_verified=False,producer_authenticated=False,whole_scope_complete=False,cases=[])
    for i,(name,raw) in enumerate(reader.harmless_cases().items()):
        p['cases'].append({'case':name,'input_sha256':reader._sha(raw),'input_bytes':len(raw),'input_unchanged':True,
            'constructor_entered':i==0,'keys_call_returned':i==0,'context_manager_returned':i==0,
            'native_format_error_observed':i!=0,'unexpected_error_observed':False,
            'expected':'normal_header' if i==0 else 'native_rejection','raw_keys_or_values_collected':False})
    return p


def envelope(c,p):
    recipe=host.reader_trial_contract(c)
    return {'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'observer_before':dict(CONTEXT),'observer_after':dict(CONTEXT),'same_observer_executable_before_after':True,
        'packet':p,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_harmless_case_bytes_and_fixture_scope_do_not_become_native_qualification(version):
    c=config(version);raw=reader.harmless_cases()['normal.safetensors'];size=struct.unpack('<Q',raw[:8])[0]
    assert json.loads(raw[8:8+size])['guard']['data_offsets']==[0,4] and raw[8+size:]==b'\0'*4
    forbidden=reader.harmless_cases()['forbidden-object.safetensors'];length=struct.unpack('<Q',forbidden[:8])[0]
    assert json.loads(forbidden[8:8+length])['__metadata__']['guard']=={'nested':True}
    assert all(b'pickle' not in v and b'__reduce__' not in v for v in reader.harmless_cases().values())
    e=envelope(c,packet(c));result=host.project_header_trial(e,config=c)
    assert result['native_header_controls_observed'] and result['data_scope']=='EXAMPLE'
    assert not result['producer_authenticated'] and not result['actual_model_consumption_verified']
    assert not result['fallback_selection_verified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('damage',['case-hash','private','bool','source','stdin','effect','outcome','entry-before-error','package-scope','time','gap-type','policy-value','legacy-schema'])
def test_malformed_wire_or_partial_claim_cannot_qualify(damage):
    c=config();p=packet(c);e=envelope(c,p)
    if damage=='case-hash':p['cases'][0]['input_sha256']='0'*64
    elif damage=='private':p['cases'][0]['private']='EXAMPLE-secret'
    elif damage=='bool':p['cases'][0]['keys_call_returned']=1
    elif damage=='source':e['source_after_sha256']='0'*64
    elif damage=='stdin':e['stdin_sha256']='0'*64
    elif damage=='effect':p['actual_model_consumption_verified']=True
    elif damage=='outcome':p['normal_header_processed']=False
    elif damage=='entry-before-error':p['cases'][1]['constructor_entered']=True
    elif damage=='package-scope':p['package_version_scope']='assumed'
    elif damage=='time':p['finished_ns']=0
    elif damage=='policy-value':p['reader_policy_value']='pt'
    elif damage=='legacy-schema':p['schema']='guard-sglang-native-reader-header-trial/1'
    else:p['gap']={}
    with pytest.raises(ValueError):host.project_header_trial(e,config=c)


@pytest.mark.parametrize('damage',['binding','cleanup','parent','actor','truncated'])
def test_partial_native_facts_remain_with_explicit_collection_gap(damage):
    c=config();p=packet(c);e=envelope(c,p)
    if damage=='binding':e['binding_after_sha256']='0'*64
    elif damage=='cleanup':e['transport_report']['cleanup_errors']=['EXAMPLE-secret-cleanup']
    elif damage=='parent':p['EXAMPLE_private_parent_override']=True
    elif damage=='actor':e['observer_after']['pid']+=1
    else:p.update(stage='native_header_controls',cases=p['cases'][:1],gap='NATIVE_READER_TRIAL_UNAVAILABLE',normal_header_processed=False,native_format_object_and_corrupt_controls_complete=False)
    result=host.project_header_trial(e,config=c)
    assert result['packet']['cases'] and not result['collection_usable'] and not result['native_header_controls_observed']
    assert 'EXAMPLE-secret-cleanup' not in repr(result)


@pytest.mark.parametrize('damage',['version','policy-none','input-kind','case','env-private'])
def test_missing_policy_or_structured_wrong_inputs_fail_cleanly(damage):
    c=config()
    if damage=='version':c['version']=[]
    elif damage=='policy-none':c['supply_allowed_readers']=None
    elif damage=='input-kind':c['input_kind']={}
    elif damage=='case':c['cases']['corrupt.safetensors']['bytes']+=1
    else:c['environment_ref']['private']='EXAMPLE-secret'
    with pytest.raises(ValueError):host.reader_trial_contract(c)
    c=config();c['supply_allowed_readers']=[];reader.validate_input(c) # Explicit none-approved is not missing input.


def test_actual_module_absence_is_not_a_synthetic_native_success():
    c=config();result=reader.run_header_trials(c,None,actual_package_version='0.5.3',context_reader=lambda:dict(CONTEXT))
    assert result['gap'] in ('NATIVE_MODULE_UNAVAILABLE','POSIX_PRIVATE_TRIAL_REQUIRED')
    assert not result['cases'] and not result['normal_header_processed'] and not result['producer_authenticated']
    assert not host.project_header_trial(envelope(c,result),config=c)['collection_usable']


@pytest.mark.parametrize('values,matched',[(['safetensors'],'safetensors'),([reader.READER],reader.READER),([],None),(['pt'],None),(['SafeTensors'],None)])
def test_exact_existing_reader_family_policy_is_preserved_without_broadening_other_values(values,matched):
    c=config();c['supply_allowed_readers']=values;reader.validate_input(c)
    assert reader.approved_policy_reader(c)==matched
    if matched:
        p=packet(c);result=host.project_header_trial(envelope(c,p),config=c)
        assert result['packet']['reader_policy_value']==matched and result['data_scope']=='EXAMPLE'


def test_unregistered_or_python_substitute_exports_are_never_invoked(monkeypatch):
    c=config();module=types.ModuleType(reader.MODULE);module.__file__='/EXAMPLE/unloaded.so'
    with pytest.raises(ValueError,match='NATIVE_MODULE_UNAVAILABLE'):reader._checked_extension(module,'e'*64)
    monkeypatch.setitem(reader.sys.modules,reader.MODULE,module)
    with pytest.raises(ValueError):reader._checked_extension(module,'e'*64)


def test_invalid_context_is_not_retained_or_redacted_after_the_fact():
    context={**CONTEXT,'pid':os.getpid(),'uid':os.geteuid() if hasattr(os,'geteuid') else 1000,'private':'EXAMPLE-secret'}
    with pytest.raises(ValueError,match='CURRENT_PROCESS_CONTEXT_UNVERIFIED'):reader._current_context(lambda:context)


def test_original_EVD_qualification_and_independent_reader_implementation_are_preserved(monkeypatch):
    from test_native_b_parent_results import world
    _,capture,_=world(monkeypatch);c=config();p=packet(c);e=envelope(c,p)
    result=host.header_trial_evidence_inputs(capture,e,config=c,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64)
    obs=result['observations']
    assert obs['supply_boot_complete']=={'value':False,'collected':True}
    assert obs['supply_boot_record_authenticated']=={'value':False,'collected':True}
    assert 'actual_engine_reader_fallback_effects' in obs['supply_boot_missing']['value']
    assert not result['whole_scope_complete'] and not result['normal_reader_implementation_correspondences']
    with pytest.raises(ValueError,match='SCOPE_UNVERIFIED'):
        host.header_trial_evidence_inputs(capture,e,config=c,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='0'*64)
