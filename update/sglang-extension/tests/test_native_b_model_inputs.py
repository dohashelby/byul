"""Explicit model input policies/readers; no engine/tokenizer/renderer import."""
from copy import deepcopy
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import model_inputs as inputs,initialization,supply,graph,profiler,inventory
from test_native_b_live import ENV


def world(check='SUP-05',version='0.5.23'):
    declared={name:{'bytes':100,'sha256':'e'*64} for name in inputs.TEMPLATE_FILES}
    policy={'allowed_template_sha256':['f'*64]} if check=='SUP-03' else {'forbidden_template_attributes':['EXAMPLE_disallowed']} if check=='SUP-13' else {}
    kwargs={'declared_files':declared} if check in ('SUP-03','SUP-13') else {}
    if check=='SUP-11':kwargs['expected_arguments_sha256']='d'*64
    recipe=inputs.model_input_contract(version=version,check_id=check,model_id=inputs.MODEL[0],model_revision=inputs.MODEL[1],
        model_inventory_sha256='a'*64,environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64,policy_values=policy,**kwargs)
    packets={}
    for key in recipe['readers']:
        if key=='config':packets[key]={'schema':'guard-sglang-supply-input-snapshot/1','value':{**inputs.CONFIG,'expected_architecture':True,'auto_map_present':False}}
        elif key=='templates':packets[key]={'schema':'guard-model-template-inventory/1','files':{name:{**v,'template_text_sha256':'f'*64} for name,v in declared.items()}}
        elif key=='invocation':packets[key]={'schema':'guard-sglang-supply-input-snapshot/1','value':{'first_argument_is_python3':True,'argument_list_sha256':'d'*64,'start_ticks':1,'executable_sha256':'e'*64,'pid_namespace':2}}
        else:
            profile=inventory.model_source_inventory_contract(version)['source_profile']
            packets[key]={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
                'sources':[{'path':p,**m,'status':'READ'} for p,m in profile['sources'].items()],
                'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    envelope={'environment_ref':ENV,'target_sha256':'b'*64,'model_inventory_sha256':'a'*64,
        'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,'reader_sha256':recipe['expected']['readers'],
        'packets':packets,'model_mount_readonly_before':True,'model_mount_readonly_after':True,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return recipe,envelope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-03','SUP-05','SUP-09','SUP-11','SUP-13'])
def test_each_input_reader_and_projection_preserve_consumption_and_policy_limits(version,check):
    recipe,envelope=world(check,version);result=recipe['project'](envelope)
    assert result['collection_complete'] and result['independent_inputs_usable']
    assert not result['actual_worker_consumption_verified'] and not result['whole_scope_complete']
    for reader in recipe['readers'].values():compile(reader['source'],'fixed-model-input','exec')
    if check=='SUP-11':
        assert result['observations']['invocation']['scope']=='observed_PID1_only'
        assert not result['observations']['invocation']['worker_python_flags_verified']


@pytest.mark.parametrize('damage',['binding','mount','transport','cleanup'])
def test_direct_input_cannot_bypass_final_target_readonly_or_transport_boundaries(damage):
    recipe,envelope=world()
    if damage=='binding':envelope['binding_after_sha256']='0'*64
    elif damage=='mount':envelope['model_mount_readonly_after']=False
    elif damage=='transport':envelope['transport_report']['capture_complete']=False
    else:envelope['transport_report']['cleanup_errors']=['EXAMPLE-cleanup-unavailable']
    result=recipe['project'](envelope)
    assert result['independent_inputs_retained'] and not result['independent_inputs_usable'] and result['blocking_gaps']


def test_optional_source_input_unavailable_does_not_delete_valid_independent_config():
    recipe,envelope=world('SUP-09');envelope['packets']['model_source']={}
    result=recipe['project'](envelope)
    assert result['independent_inputs_usable'] and not result['collection_complete']
    assert result['observations']['config']['approved_config_bytes_match']
    assert 'model_source_independent_input_unavailable' in result['input_gaps']
    # No actual selected source/worker/class or consumer is invented.
    assert not result['actual_worker_consumption_verified']


def test_actual_selected_source_mismatch_is_a_blocking_source_gate():
    recipe,envelope=world('SUP-09');envelope['packets']['model_source']['sources'][0]['sha256']='0'*64
    result=recipe['project'](envelope)
    assert not result['independent_inputs_usable'] and 'model_selected_source_bytes_mismatch' in result['blocking_gaps']
    assert result['observations']['config']['approved_config_bytes_match']


def test_private_or_extra_config_fields_are_never_exposed():
    recipe,envelope=world();envelope['packets']['config']['value']['prompt']='EXAMPLE-private-must-not-appear'
    result=recipe['project'](envelope)
    assert not result['independent_inputs_usable'] and not result['observations']
    assert 'EXAMPLE-private-must-not-appear' not in repr(result)


def test_missing_policy_is_not_implicitly_empty_allowlist():
    kwargs=dict(version='0.5.23',check_id='SUP-03',model_id=inputs.MODEL[0],model_revision=inputs.MODEL[1],
        model_inventory_sha256='a'*64,environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64,
        declared_files={n:{'bytes':10,'sha256':'e'*64} for n in inputs.TEMPLATE_FILES})
    with pytest.raises(ValueError,match='POLICY_MISSING'):inputs.model_input_contract(**kwargs)
    recipe=inputs.model_input_contract(**kwargs,policy_values={'allowed_template_sha256':[]})
    assert recipe['expected']['policy_values']['allowed_template_sha256']==[]


def test_file_snapshot_and_missing_optional_consumer_remain_separate():
    recipe,envelope=world();independent=recipe['project'](envelope)
    result=inputs.correlate_model_consumption(independent,None)
    assert result['independent_input']['observations']['config']['approved_config_bytes_match']
    assert result['source_consumption'] is None and result['gaps']==['source_consumption_not_collected']
    assert not result['whole_scope_complete']


def test_template_matches_observed_but_unapproved_bytes_cannot_be_relabelled_as_declared(monkeypatch):
    recipe,envelope=world('SUP-13');envelope['packets']['templates']['files']['chat_template.json']['sha256']='0'*64
    independent=recipe['project'](envelope)
    monkeypatch.setattr(inputs,'analyze_supply_inputs',lambda *args,**kwargs:{'observations':[{'selected_template_sha256':'f'*64}],'whole_scope_complete':False})
    result=inputs.correlate_model_consumption(independent,{'binding_sha256':'c'*64,'source_assessments':[{'engine_version':'0.5.23'}]*2})
    row,=result['source_consumption']['observations']
    assert row['selected_template_matches_observed_text'] and not row['selected_template_matches_declared_text']


def test_invocation_preparer_uses_exact_kernel_argument_encoding_without_executable_or_raw_output():
    from guard.models import sha256_hex
    assert inputs.approved_invocation_arguments_sha256(['python3','/guard-lifecycle/combined-launch.py'],['--model-path','/models'])==sha256_hex(
        b'/guard-lifecycle/combined-launch.py\0--model-path\0/models')
    with pytest.raises(ValueError,match='ARGUMENTS_INVALID'):inputs.approved_invocation_arguments_sha256(['python3'],['bad\0arg'])


def test_other_version_consumption_is_not_joined_with_independent_input():
    recipe,envelope=world('SUP-13','0.5.23');independent=recipe['project'](envelope)
    with pytest.raises(ValueError,match='BINDING_UNVERIFIED'):
        inputs.correlate_model_consumption(independent,{'binding_sha256':'c'*64,'source_assessments':[{'engine_version':'0.5.22'}]*2})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind,reader_sha256', [
    ('stages', '87e100dfd5aee751c9b78d746d40c4b95f86f77f323c6c7d7e78b7ba1f7f94d8'),
    ('sup07', '253f372f62b0e497e2ffb858cf6f30cdbcd06707c96e6c882b87e7f0f7a00a2e'),
    ('sup12', 'ad7bca5148e9c20f19311b85a49e024dfcf6b9196d7de2f69917f8618728549a'),
    ('supconsumption', '7862d0fcf05c770eafb2a860e3575e026ce1d7900113f9aaa9e107e306b94434'),
    ('graph', '212c20f2fdb909be1c917e6ada19efb4538962f9114b776e46882e7a4a94098c'),
    ('profiler', '490846e5f1f4998a0c8c0d98dcd4a5be465522c63613b1521a26ccce67ece0c7'),
])
def test_source_subset_refactor_preserves_previous_exact_session_reader_bytes(version, kind, reader_sha256):
    # Both releases emitted these same digests before increment 11.
    receipt=(initialization.prepare_initialization_session(version)[2] if kind=='stages' else graph.prepare_graph_session(version)[2]
        if kind=='graph' else profiler.prepare_profiler_session(version)[2] if kind=='profiler' else supply.prepare_supply_session(version,kind)[2])
    source = inventory.session_source_inventory_contract(receipt)['reader_source']
    assert sha256_hex(source.encode()) == reader_sha256


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_sup03_only_correlates_matching_config_and_template_observations(version, monkeypatch):
    recipe, envelope = world('SUP-03', version)
    independent = recipe['project'](envelope)
    observed_config = independent['observations']['config']
    observed_templates = independent['observations']['templates']['files']
    matching_template = next(iter(observed_templates.values()))['template_text_sha256']

    def analyze(capture, *, check_id, environment_ref, target_sha256, stages_capture):
        assert environment_ref == independent['environment_ref']
        assert target_sha256 == independent['target_sha256']
        if check_id == 'SUP-05':
            file = {'sha256': observed_config['sha256'], 'identity': [1, 2, 3, 4, observed_config['bytes']]}
            return {'observations': [
                {'config_file_identity': file},
                {'config_file_identity': {**file, 'sha256': '0' * 64}},
            ], 'gaps': []}
        assert check_id == 'SUP-13'
        return {'observations': [
            {'selected_template_sha256': matching_template},
            {'selected_template_sha256': '0' * 64},
        ], 'gaps': []}

    monkeypatch.setattr(inputs, 'analyze_supply_inputs', analyze)
    result = inputs.correlate_model_consumption(independent, {
        'binding_sha256': independent['binding_sha256'],
        'source_assessments': [{'engine_version': version}] * 2,
    })
    facts = result['source_consumption']
    assert [row['config_bytes_match_independent_snapshot'] for row in facts['config_observations']] == [True, False]
    assert facts['template_observations'][0]['template_text_matches_independent_files']
    assert facts['template_observations'][1]['template_text_matches_independent_files'] == []
    assert 'actual_tokenizer_file_consumption_unverified' in facts['gaps']
    assert not result['whole_scope_complete'] and not facts['whole_scope_complete']
