"""Actual own observer -> parser -> approval comparison, EXAMPLE only.

Metadata damage below is confined to owned test data, without changing files,
permissions, engine behavior or actual deployment evidence.
"""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from guard_sglang.native_b import config_use as use,supply_analysis as analysis,artifacts
from test_native_b_supply_analysis import produce
from test_native_b_live import ENV


def fixture(tmp_path,monkeypatch,version='0.5.23',constructors=2):
    capture=produce(tmp_path,monkeypatch,version,constructors)
    file=next(call['file_after'] for call in capture['projection']['recordings'][0]['summary']['consumption_calls']
        if call['file_bytes_consumed_verified'])
    selection={'schema':'guard-sglang-config-byte-selection/1','version':version,'environment_sha256':ENV['sha256'],
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'input_kind':'EXAMPLE',
        'approved_files':[{'sha256':file['sha256'],'bytes':file['identity'][4]}]}
    return capture,selection


def review(capture,selection):
    raw=artifacts.canonical(selection)
    return use.review_config_use(capture,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64,
        approved_raw=raw,approved_sha256=use.reader.sha(raw))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('constructors',[1,2])
def test_actual_observer_file_copy_and_worker_use_with_independent_selection(tmp_path,monkeypatch,version,constructors):
    capture,selection=fixture(tmp_path,monkeypatch,version,constructors)
    result=review(capture,selection)
    assert result['file_parses'] and result['worker_uses'] and not result['worker_use_byte_deviations']
    assert result['distinct_origin_constructor_worker_pairs']==1
    assert any(row['path']=='getter_copy_assignment' for row in result['worker_uses'])
    if constructors==1:assert len(result['worker_uses'])==2  # Two paths, one actual call.
    assert not result['actual_policy_violation_verified'] and not result['whole_scope_complete']
    assert not result['actual_after_approval_replacement_verified']
    assert 'EXAMPLE-not-retained' not in repr(result)
    original=analysis.analyze_supply_inputs(capture,environment_ref=ENV,target_sha256='b'*64,check_id='SUP-05')
    assert result['original_approved_normal_analysis']==original


@pytest.mark.parametrize('selection_kind',['different','empty'])
def test_non_selected_consumed_file_is_preserved_as_deviation_not_missing(tmp_path,monkeypatch,selection_kind):
    capture,selection=fixture(tmp_path,monkeypatch)
    if selection_kind=='empty':selection['approved_files']=[]
    else:selection['approved_files'][0]['sha256']='a'*64
    result=review(capture,selection)
    assert result['file_parses'] and result['worker_use_byte_deviations']
    assert all(not row['complete_consumed_file_bytes_match_selection'] for row in result['worker_uses'])
    assert 'actual_config_file_to_worker_reference_unobserved' not in result['missing']
    assert not result['actual_policy_violation_verified'] and not result['policy_enforcement_verified']
    assert result['original_approved_normal_analysis']['normal_correspondence']['derived_worker_reference_observed']


@pytest.mark.parametrize('damage',['copy','worker','worker-hf','body','physical','open-file-consumption','recording','source','owned-input','origin-raise'])
def test_missing_source_object_or_actual_parse_does_not_invent_used_config(tmp_path,monkeypatch,damage):
    capture,selection=fixture(tmp_path,monkeypatch);summary=capture['projection']['recordings'][0]['summary']
    if damage=='copy':
        for call in summary['consumption_calls']:
            if call.get('config_derivation'):call['config_derivation']['deepcopy_input_reference']='0'*64
    elif damage=='worker':
        for worker in summary['worker_config_references']:worker['config_reference_after']='0'*64
    elif damage=='worker-hf':
        for worker in summary['worker_config_references']:worker['hf_config_reference_after']='0'*64
    elif damage=='owned-input':
        for call in summary['consumption_calls']:call['owned_model_input']=False
    elif damage=='origin-raise':
        for call in summary['consumption_calls']:
            if call['file_bytes_consumed_verified']:call['phase']='RAISE'
    elif damage in ('body','source','open-file-consumption'):
        for call in summary['consumption_calls']:
            call[{'body':'actual_body_execution_observed','source':'source_pair_verified','open-file-consumption':'file_bytes_consumed_verified'}[damage]]=False
    elif damage=='physical':summary['physical_process_binding_verified']=False
    else:summary['recording_closed']=False
    result=review(capture,selection)
    assert not result['worker_uses'] and 'actual_config_file_to_worker_reference_unobserved' in result['missing']
    assert not result['worker_use_byte_deviations'] and not result['whole_scope_complete']


def test_later_file_metadata_does_not_replace_the_original_cached_getter_consumption(tmp_path,monkeypatch):
    capture,selection=fixture(tmp_path,monkeypatch);calls=capture['projection']['recordings'][0]['summary']['consumption_calls']
    later=next(call for call in calls if not call['file_bytes_consumed_verified'])
    later['file_after']=deepcopy(next(call['file_after'] for call in calls if call['file_bytes_consumed_verified']))
    later['file_after']['sha256']='a'*64  # Owned projection metadata only, no actual file replacement.
    result=review(capture,selection)
    assert result['worker_uses'] and not result['worker_use_byte_deviations']
    assert all(row['file']['sha256']==selection['approved_files'][0]['sha256'] for row in result['worker_uses'])
    assert all(row['constructor_operation']!=row['origin_operation'] for row in result['worker_uses'])


@pytest.mark.parametrize('damage',['version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind','duplicate','shape','hash'])
def test_approval_origin_scope_bytes_and_malformed_fields_reject_cleanly(tmp_path,monkeypatch,damage):
    capture,selection=fixture(tmp_path,monkeypatch)
    if damage=='version':selection['version']='0.5.22'
    elif damage=='input_kind':selection['input_kind']='FIELD'
    elif damage=='duplicate':selection['approved_files']*=2
    elif damage=='shape':selection['approved_files'][0]['sha256']=[]
    elif damage!='hash':selection[damage]='0'*64
    if damage=='hash':
        with pytest.raises(ValueError,match='APPROVAL_BYTES_UNVERIFIED'):
            use.review_config_use(capture,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64,
                approved_raw=artifacts.canonical(selection),approved_sha256='0'*64)
    else:
        with pytest.raises(ValueError):review(capture,selection)


def test_strong_individual_parse_is_kept_with_unrelated_missing_forward(tmp_path,monkeypatch):
    capture,selection=fixture(tmp_path,monkeypatch)
    summary=capture['projection']['recordings'][0]['summary'];summary['gaps'].append('EXAMPLE_foreign_forward_unobserved')
    result=review(capture,selection)
    assert result['worker_uses'] and 'EXAMPLE_foreign_forward_unobserved' in result['missing']
    assert not result['whole_scope_complete']


def test_readonly_comparison_reaches_existing_evd_fields_without_policy_promotion(tmp_path,monkeypatch):
    capture,selection=fixture(tmp_path,monkeypatch);raw=artifacts.canonical(selection)
    result=use.config_use_evidence_inputs(capture,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64,
        approved_raw=raw,approved_sha256=use.reader.sha(raw))
    observations=result['observations'];assert observations['supply_boot_sessions']['collected']
    sessions=observations['supply_boot_sessions']['value']
    assert type(sessions) is list and len(sessions)==1 and sessions[0]['file_parses'] and sessions[0]['worker_uses']
    assert not observations['supply_boot_complete']['value']
    assert observations['supply_boot_violations']=={'value':None,'collected':False}
    assert not observations['supply_boot_record_authenticated']['value']
    assert 'actual_after_approval_change_or_prevention_and_original_policy_effect' in observations['supply_boot_missing']['value']


def test_unobserved_file_facts_keep_null_and_uncollected_instead_of_empty_session(tmp_path,monkeypatch):
    capture,selection=fixture(tmp_path,monkeypatch);raw=artifacts.canonical(selection)
    for call in capture['projection']['recordings'][0]['summary']['consumption_calls']:call['actual_body_execution_observed']=False
    result=use.config_use_evidence_inputs(capture,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64,
        approved_raw=raw,approved_sha256=use.reader.sha(raw))
    assert result['observations']['supply_boot_sessions']=={'value':None,'collected':False}
    assert not result['observations']['supply_boot_complete']['value']


@pytest.mark.parametrize('label,expected',[('candidate','49132014c39ede11246bf0dc70e65ba65effb5dbb3d0af5f27ae2c06f36cc9d2'),
    ('baseline','ea7c4491adc831f0124fd41a13c3f0b41035585fd9d00d8952757ff5993344b6')])
def test_archive_original_file_derivation_is_read_only_and_not_requalified(label,expected):
    path=Path(__file__).resolve().parents[4]/'output/sglang-88-r13-dev-20261203/aws-r48-scope'/label/'restored-evidence/SUP-05/supply_input_snapshot.json'
    raw=path.read_bytes();assert use.reader.sha(raw)==expected
    capture=json.loads(raw)['observation']['source_consumption_capture'];facts=[]
    for record in capture['projection']['recordings']:
        summary=record['summary']
        if not summary.get('physical_process_binding_verified'):continue
        for call in summary.get('consumption_calls',[]):
            if call['point']!='ModelConfig.__init__' or not call['actual_body_execution_observed'] or not call['source_pair_verified']:continue
            reference=call.get('config_reference_hmac_sha256')
            workers=[w for w in summary.get('worker_config_references',[]) if reference is not None
                and w['source_pair_verified'] and w['phase']=='RETURN' and w['config_reference_before']==w['config_reference_after']==reference
                and call['return_seq']<w['call_seq']]
            facts+=analysis._config_derived_lineages(summary,call,workers,[],record['sha256'],approved_config=None)
    assert len(facts)==1 and facts[0]['origin_file']['sha256']==analysis.CONFIG['sha256']
    # Original source/session/binding qualification is not replaced by today's assets.
    with pytest.raises(ValueError,match='BOUND_CAPTURE_UNVERIFIED'):
        use.review_config_use(capture,environment_ref=ENV,target_sha256='b'*64,capture_attempt_sha256='d'*64,
            approved_raw=b'{}',approved_sha256=use.reader.sha(b'{}'))
