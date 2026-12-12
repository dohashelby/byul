"""Owned real parser/observer fixtures; not installed SGLang or Linux/GPU proof."""
import base64
from copy import deepcopy
import contextlib
import io
import json
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import parser_effects as subject, parser_support, startup_inputs, startup_exit, armed_exit
from guard_sglang.native_b import termination_recording
from test_native_b_parser_support import world, envelope, ARGS
from test_native_b_startup_exit import example
from test_native_b_armed_exit import final_frame
from test_native_b_termination import produce as termination_produce


def episode(tmp_path, monkeypatch, version='0.5.23'):
    preparation, recipe, probe, server, _, actor, _, _, _, _ = world(tmp_path, monkeypatch, version)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr), pytest.raises(SystemExit):
        server.prepare_server_args(startup_inputs.startup_trial_arguments(preparation, 'configuration_parse_rejection', ARGS))
    env = envelope(recipe, probe, actor, preparation)
    rows = [json.loads(line) for line in env['records_raw'].splitlines()]
    raw = stderr.getvalue().encode()
    error = {'schema': 'guard-sglang-protected-cli-stderr/1', 'version': version,
        **{key: preparation[key] for key in startup_inputs.BINDINGS}, 'context': deepcopy(actor['context']),
        'arguments_sha256': preparation['configuration_rejection_arguments_sha256'],
        'raw': raw, 'raw_sha256': sha256_hex(raw), 'data_origin': 'EXAMPLE',
        'observed_started_ns': rows[0]['monotonic_ns']-1,
        'observed_finished_ns': rows[-1]['monotonic_ns']+1, 'capture_complete': True}
    return preparation, env, error


def worker_bundle(tmp_path, monkeypatch, preparation):
    tmp_path.mkdir()
    config, receipt, env, raw = example(tmp_path, monkeypatch, preparation['version'])
    for key in subject.SCOPE:config['watch'][key] = preparation[key]
    pin = sha256_hex(canonical_json(config))
    env.update(stdin_sha256=pin, binding_before_sha256=preparation['binding_sha256'],
        binding_after_sha256=preparation['binding_sha256'])
    env['packet']['input_sha256'] = pin
    for key in subject.SCOPE:env['packet']['watch_packet'][key] = preparation[key]
    return {'config': config, 'receipt': receipt, 'envelope': env}


def termination_bundle(tmp_path, monkeypatch, preparation):
    tmp_path.mkdir()
    receipt, raw, *_ = termination_produce(tmp_path, monkeypatch, preparation['version'])
    config, _, env, _ = final_frame(preparation['version'])
    # Rebuild only owned fixture envelopes around actual fixture producer bytes.
    config = armed_exit.prepare_armed_exit_collection(json.loads(env['arm_raw'])['actor_after_pidfd'], receipt,
        **{key: preparation[key] for key in subject.SCOPE}, timeout_ms=100, arm_validity_ms=80)
    recipe = armed_exit.armed_exit_contract(config, receipt)
    rows = [json.loads(line) for line in raw.splitlines()]
    first, last = rows[0]['monotonic_ns'], rows[-1]['monotonic_ns']
    prefix = raw.splitlines(keepends=True)[0]
    arm = json.loads(env['arm_raw']); arm.update(
        input_sha256=recipe['stdin_sha256'], receipt_sha256=config['receipt_sha256'], nonce=config['nonce'],
        **{key: preparation[key] for key in subject.SCOPE}, prefix_sha256=sha256_hex(prefix), prefix_bytes=len(prefix),
        prefix_read_finished_ns=first+1, first_check_started_ns=first+4, first_check_finished_ns=first+5,
        expires_ns=first+4+80000000)
    arm['actor_after_pidfd'].update(observed_started_ns=first+2, observed_finished_ns=first+3)
    arm['observer'].update(observed_started_ns=first-4, observed_finished_ns=first-3)
    arm['file_identity'][5] = len(prefix)
    env.update(stdin_sha256=recipe['stdin_sha256'], arm_raw=canonical_json(arm)+b'\n',
        binding_before_sha256=preparation['binding_sha256'], binding_after_sha256=preparation['binding_sha256'])
    packet = env['packet'];packet.update(input_sha256=recipe['stdin_sha256'], receipt_sha256=config['receipt_sha256'],
        started_ns=first-5, finished_ns=last+20, arm_sha256=sha256_hex(env['arm_raw']),
        exit_between_monotonic_ns=[first+4,last+3], read_started_ns=last+5, read_finished_ns=last+10,
        recording_sha256=sha256_hex(raw), recording_bytes=len(raw), recording_base64=base64.b64encode(raw).decode())
    packet['file_identity_after'][5] = len(raw)
    return {'config': config, 'receipt': receipt, 'envelope': env}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_actual_parser_stderr_is_only_fixed_correspondence_not_worker_or_cleanup(tmp_path, monkeypatch, version):
    preparation, env, error = episode(tmp_path, monkeypatch, version)
    result = subject.review_configuration_episode(env, preparation=preparation, error_original=error)
    fact = result['facts']['error_correspondence']
    assert fact['same_actor_attempt_fixed_diagnostic_correspondence']
    assert not fact['log_writer_and_sink_authenticated'] and not fact['unbroken_error_propagation_verified']
    assert 'raw' not in fact and error['raw'].decode() not in repr(result)
    assert result['facts']['absent_worker_record_is_not_worker_absence']
    assert 'actual_source_worker_inventory_or_independent_absence_probe' in result['missing']
    assert 'independent_protected_same_cause_error_original' not in result['missing']
    assert result['observations']['activation_violations'] == {'value':None, 'collected':False}
    assert not result['observations']['activation_scope_complete']['value'] and not result['whole_check_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_source_worker_failure_release_return_and_exit_remain_separate(tmp_path, monkeypatch, version):
    preparation, env, error = episode(tmp_path, monkeypatch, version)
    worker = worker_bundle(tmp_path/'worker', monkeypatch, preparation)
    term = termination_bundle(tmp_path/'termination', monkeypatch, preparation)
    result = subject.review_configuration_episode(env, preparation=preparation, error_original=error,
        worker_bundles=[worker], termination_bundles=[term])
    state, = result['facts']['worker_states']; release, = result['facts']['termination_states']
    assert state['eligible_source_worker_role_observed'] and state['source_stage_raises']
    assert not state['parent_cli_rejection_proves_worker_failure'] and not state['failure_cause_link_verified']
    assert release['same_worker_source_release_and_kernel_exit_observed']
    assert release['source_release_returns'] and release['stage_raise_then_release_pairs']
    assert not release['resource_reclamation_verified'] and not release['device_completion_verified']
    assert release['release_return_is_not_cleanup_effect'] and release['temporal_order_is_not_cause']
    assert 'recording_end_unobserved' in state['retained_collection']['missing']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('damage', ['attempt','policy','plan','context','arguments','hash','raw-list','size','clock','origin','extra'])
def test_error_original_boundaries_reject_without_error_payload(tmp_path, monkeypatch, damage):
    preparation, env, error = episode(tmp_path, monkeypatch)
    if damage=='attempt':error['attempt_sha256']='0'*64
    elif damage=='policy':error['policy_sha256']='0'*64
    elif damage=='plan':error['normal_launch_plan_sha256']='0'*64
    elif damage=='context':error['context']['start_ticks']+=1
    elif damage=='arguments':error['arguments_sha256']='0'*64
    elif damage=='hash':error['raw_sha256']='0'*64
    elif damage=='raw-list':error['raw']=[]
    elif damage=='size':error['raw']=b'X'*(subject.MAX_ERROR_BYTES+1)
    elif damage=='clock':error['observed_started_ns']=error['observed_finished_ns']+1
    elif damage=='origin':error['data_origin']='FIELD_CANDIDATE'
    else:error['cleanup_verified']=True
    with pytest.raises(ValueError,match='ERROR_ORIGINAL_UNVERIFIED'):
        subject.review_configuration_episode(env, preparation=preparation, error_original=error)


@pytest.mark.parametrize('damage', ['missing','incomplete','duplicate','late-window','different'])
def test_incomplete_or_ambiguous_error_preserves_missing_without_fabricating_violation(tmp_path, monkeypatch, damage):
    preparation, env, error = episode(tmp_path, monkeypatch)
    if damage=='missing':error=None
    elif damage=='incomplete':error['capture_complete']=False
    elif damage=='duplicate':error['raw']*=2;error['raw_sha256']=sha256_hex(error['raw'])
    elif damage=='late-window':error['observed_started_ns']=error['observed_finished_ns']
    else:error['raw']=b'EXAMPLE other error\n';error['raw_sha256']=sha256_hex(error['raw'])
    result=subject.review_configuration_episode(env, preparation=preparation, error_original=error)
    assert 'independent_protected_same_cause_error_original' in result['missing']
    assert not result['whole_check_verified'] and not result['observations']['activation_violations']['collected']


@pytest.mark.parametrize('damage', ['scope','origin','duplicate','foreign-field','list'])
def test_worker_scope_and_shape_not_joined_by_pid_or_value(tmp_path, monkeypatch, damage):
    preparation, env, _=episode(tmp_path, monkeypatch)
    worker=worker_bundle(tmp_path/'worker',monkeypatch,preparation);workers=[worker]
    if damage=='scope':worker['config']['watch']['attempt_sha256']='0'*64
    elif damage=='origin':worker['envelope']['data_origin']='FIELD_CANDIDATE'
    elif damage=='duplicate':workers.append(deepcopy(worker))
    elif damage=='foreign-field':worker['cleanup_verified']=True
    else:workers=[[]]
    with pytest.raises(ValueError):subject.review_configuration_episode(env,preparation=preparation,worker_bundles=workers)


def test_unqualified_transport_or_missing_role_remains_diagnostic(tmp_path,monkeypatch):
    preparation,env,_=episode(tmp_path,monkeypatch)
    worker=worker_bundle(tmp_path/'worker',monkeypatch,preparation)
    worker['envelope']['transport_report']['capture_complete']=False
    result=subject.review_configuration_episode(env,preparation=preparation,worker_bundles=[worker])
    state,=result['facts']['worker_states']
    assert state['source_worker_roles'] and not state['eligible_source_worker_role_observed']
    assert 'actual_worker_source_role_or_retained_collection_unverified' in result['missing']
    assert state['retained_collection']['facts']['original_recording_sha256']


def test_release_without_actual_source_worker_role_is_not_joined(tmp_path,monkeypatch):
    preparation,env,_=episode(tmp_path,monkeypatch)
    term=termination_bundle(tmp_path/'termination',monkeypatch,preparation)
    result=subject.review_configuration_episode(env,preparation=preparation,termination_bundles=[term])
    state,=result['facts']['termination_states']
    assert state['source_release_returns'] and not state['same_source_worker_generation_observed']
    assert not state['same_worker_source_release_and_kernel_exit_observed']


def test_order_detail_bound_does_not_hide_total_or_invent_causal_pairs():
    failed=[{'operation':index,'finished_ns':index} for index in range(100)]
    releases=[{'operation':1000+index,'started_ns':200} for index in range(100)]
    details,total=subject._ordered_effect_pairs(failed,releases)
    assert total==10000 and len(details)==subject.MAX_ORDER_DETAILS==64
    assert total-len(details)==9936
    details,total=subject._ordered_effect_pairs(failed,[{'operation':1000,'started_ns':0}])
    assert total==1 and details==[{'raise_operation':0,'release_operation':1000}]
    assert subject._ordered_effect_pairs(failed,[])==([],0)


@pytest.mark.parametrize('damage',['scope','duplicate','transport'])
def test_termination_source_and_exit_gate_are_not_replaced_by_a_release_return(tmp_path,monkeypatch,damage):
    preparation,env,_=episode(tmp_path,monkeypatch)
    worker=worker_bundle(tmp_path/'worker',monkeypatch,preparation)
    term=termination_bundle(tmp_path/'termination',monkeypatch,preparation);terms=[term]
    if damage=='scope':term['config']['watch']['attempt_sha256']='0'*64
    elif damage=='duplicate':terms.append(deepcopy(term))
    else:term['envelope']['transport_report']['cleanup_errors']=['EXAMPLE-owned-transport-cleanup-unconfirmed']
    if damage!='transport':
        with pytest.raises(ValueError):subject.review_configuration_episode(env,preparation=preparation,
            worker_bundles=[worker],termination_bundles=terms)
    else:
        result=subject.review_configuration_episode(env,preparation=preparation,worker_bundles=[worker],termination_bundles=terms)
        state,=result['facts']['termination_states']
        assert state['source_release_returns'] and not state['same_worker_source_release_and_kernel_exit_observed']
        assert not state['retained_collection']['collection_usable']
        assert not state['resource_reclamation_verified']
