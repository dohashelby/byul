"""Explicit independent approval input fixtures, never actual policy authority."""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import config_decision_approval as subject,config_decision,config_import_observation as source
from guard_sglang.native_b import config_decision_observation as observer,supply
from test_native_b_approved_worker_dependencies import inputs


def approval(version='0.5.23',missing=None):
    args=inputs(version);a=json.loads(args['approved_raw']);m=json.loads(args['modules_raw'])
    original=deepcopy(a['artifacts'][0]);m['modules']=[]
    for i,name in enumerate(subject.MODULES):
        row={**original,'relative':'lib/approved-source-'+str(i)+'.py','role':'source','require_executable_mapping':False,
            'sha256':supply.release(version)['sources'][source.HF.replace('.','/')+'.py']['sha256'] if i==0 else str(i)*64}
        a['artifacts'].append(row)
        if name!=missing:m['modules'].append({'module':name,'root':row['root'],'relative':row['relative']})
    args['approved_raw']=canonical_json(a);args['approved_sha256']=sha256_hex(args['approved_raw'])
    m['artifact_selection_sha256']=args['approved_sha256'];args['modules_raw']=canonical_json(m);args['modules_sha256']=sha256_hex(args['modules_raw'])
    return args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_independent_module_file_selection_binds_replay_inputs_without_claiming_authority(version):
    args=approval(version);original=deepcopy(args);r=subject.prepare_approved_config_decision(**args)
    assert args==original and r['required_source_selection_inputs_present'] and not r['missing']
    assert len(r['source_selections'])==3 and r['policy']['auto_config_source_sha256']=='1'*64
    assert r['policy']['resolver_source_sha256']=='2'*64 and r['bootstrap']['source_approval_inputs_present']
    assert r['planning_actor_identity_discarded'] and 'expected_context' not in r['policy']
    assert not r['actual_selected_sources_verified'] and not r['approval_origin_authenticated']
    assert config_decision.validate_config_decision_policy(r['policy']) == r['policy']
    assert r['policy_sha256'] == sha256_hex(canonical_json(r['policy']))
    assert not r['actual_import_or_policy_effect_verified'] and not r['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('missing',subject.MODULES)
def test_missing_independent_mapping_never_uses_observed_or_catalog_values_as_external_approval(version,missing):
    r=subject.prepare_approved_config_decision(**approval(version,missing))
    assert not r['required_source_selection_inputs_present'] and r['missing']
    if missing==source.AUTO:assert r['policy']['auto_config_source_sha256'] is None
    if missing==observer.RESOLVER_MODULE:assert r['policy']['resolver_source_sha256'] is None
    assert not any(row['module']==missing for row in r['source_selections'])
    assert not r['approval_origin_authenticated'] and not r['whole_check_verified']


@pytest.mark.parametrize('damage',['image','module-hash','artifact-hash','ambiguous','type'])
def test_scope_unknown_bytes_and_ambiguous_approvals_fail_before_preparation(damage):
    args=approval()
    if damage=='module-hash':args['modules_sha256']='0'*64
    elif damage=='artifact-hash':args['approved_sha256']='0'*64
    else:
        m=json.loads(args['modules_raw'])
        if damage=='image':m['image_proof_sha256']='0'*64
        elif damage=='ambiguous':m['modules'].append(deepcopy(m['modules'][0]))
        else:m['modules'][0]['module']=[]
        args['modules_raw']=canonical_json(m);args['modules_sha256']=sha256_hex(args['modules_raw'])
    with pytest.raises(ValueError):subject.prepare_approved_config_decision(**args)


@pytest.mark.parametrize('damage',['role','locked-hf'])
def test_unqualified_source_role_or_locked_tag_difference_keeps_explicit_missing_input(damage):
    args=approval();a=json.loads(args['approved_raw']);m=json.loads(args['modules_raw'])
    name=source.AUTO if damage=='role' else source.HF
    mapping=next(e for e in m['modules'] if e['module']==name)
    entry=next(e for e in a['artifacts'] if (e['root'],e['relative'])==(mapping['root'],mapping['relative']))
    if damage=='role':entry['role']='native_dependency'
    else:entry['sha256']='0'*64
    args['approved_raw']=canonical_json(a);args['approved_sha256']=sha256_hex(args['approved_raw'])
    m['artifact_selection_sha256']=args['approved_sha256'];args['modules_raw']=canonical_json(m);args['modules_sha256']=sha256_hex(args['modules_raw'])
    r=subject.prepare_approved_config_decision(**args)
    assert not r['required_source_selection_inputs_present'] and r['missing']
    if damage=='role':assert r['policy']['auto_config_source_sha256'] is None
    else:assert 'hf_source_approval_differs_from_locked_sglang_source' in r['missing']


def session_receipt(contract, *, helpers=True):
    assets={'supconsumption-supply-settings.json':{'bytes':128,'sha256':'b'*64},
            'guard_supply_sensor.py':{'bytes':64,'sha256':'c'*64}}
    if helpers:
        for name,raw in contract['assets'].items():
            assets['guard_'+name]={'bytes':len(raw),'sha256':contract['asset_sha256'][name]}
    return {'slot':'supconsumption','version':contract['policy']['version'],'session':'a'*32,'assets':assets}


def test_decision_producer_installation_binds_exact_helpers_to_one_current_session():
    args=approval();r=subject.prepare_approved_config_decision(**args)
    contract=r['bootstrap']
    plan=config_decision.bind_config_decision_bootstrap(r['policy'],session_receipt(contract))
    assert plan['session']=='a'*32 and plan['settings_sha256']=='b'*64
    assert plan['session_assets_bound'] and len(plan['installation_assets'])==2
    assert not plan['root_bootstrap_registered'] and not plan['producer_bootstrap_ready']
    assert plan['missing']==['current_supply_sensor_decision_install_entry']
    assert not plan['actual_import_or_policy_effect_verified'] and not plan['whole_check_verified']
    bound=subject.prepare_approved_config_decision(**args,supply_session_receipt=session_receipt(contract))
    assert bound['installation']['session_assets_bound'] and not bound['installation']['producer_bootstrap_ready']


def test_decision_producer_installation_names_missing_session_assets():
    args=approval();r=subject.prepare_approved_config_decision(**args)
    plan=config_decision.bind_config_decision_bootstrap(r['policy'],session_receipt(r['bootstrap'],helpers=False))
    assert not plan['session_assets_bound']
    assert 'session_decision_asset_not_installed:guard_config_decision_observation.py' in plan['missing']
    assert 'session_decision_asset_not_installed:guard_config_import_observation.py' in plan['missing']
    assert 'current_supply_sensor_decision_install_entry' in plan['missing']
    assert not plan['producer_bootstrap_ready']


def test_decision_producer_installation_rejects_a_different_session_scope():
    args=approval();r=subject.prepare_approved_config_decision(**args)
    receipt=session_receipt(r['bootstrap'])
    for damage,value in (('slot','sup12'),('session','short'),('version','0.5.21')):
        broken={**receipt,damage:value}
        with pytest.raises(ValueError,match='INSTALLATION_SESSION_UNVERIFIED'):
            config_decision.bind_config_decision_bootstrap(r['policy'],broken)
