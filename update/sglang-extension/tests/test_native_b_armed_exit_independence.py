"""Independent pidfd state survives only a separate journal parse failure.

OWN example ARM/kernel/file metadata only; no native Linux/engine execution.
"""
import base64
from copy import deepcopy
import json
import stat
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import armed_exit,normal_episode,termination_recording
from test_native_b_armed_exit import final_frame


def original(envelope,raw):
    packet=envelope['packet'];packet.update(recording_base64=base64.b64encode(raw).decode(),
        recording_sha256=sha256_hex(raw),recording_bytes=len(raw))
    packet['file_identity_after'][5]=len(raw)


def truncate_own_example(envelope):
    raw=base64.b64decode(envelope['packet']['recording_base64'])+b'{"EXAMPLE-unfinished'
    original(envelope,raw);return raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_independent_ARM_and_pidfd_exit_is_not_erased_by_a_separate_tail_parser_failure(version):
    config,receipt,envelope,_=final_frame(version,ended=True)
    raw=truncate_own_example(envelope)
    result=armed_exit.project_armed_exit(envelope,config=config,receipt=receipt);facts=result['facts']
    assert facts['independent_pidfd_exit_observed'] and not facts['independent_pidfd_exit_collection_gaps']
    assert not facts['termination_journal_parser_accepted'] and facts['historical_summary'] is None
    assert facts['original_recording_sha256']==sha256_hex(raw)
    assert not result['collection_usable'] and not facts['actual_OS_exit_interval_observed']
    assert 'historical_termination_parser_rejected' in result['missing']
    assert not facts['cleanup_verified'] and not facts['exit_cause_verified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('damage',['binding','transport','cleanup','reader-gap','file-mode','clock'])
def test_no_other_target_permission_transport_cleanup_reader_or_clock_gap_is_ignored(damage):
    config,receipt,envelope,_=final_frame(ended=True)
    if damage!='clock':truncate_own_example(envelope)
    if damage=='binding':envelope['binding_after_sha256']='0'*64
    if damage=='transport':envelope['transport_report']['collection_gap']=True
    if damage=='cleanup':envelope['transport_report']['cleanup_errors']=['EXAMPLE_CLEANUP_UNVERIFIED']
    if damage=='reader-gap':envelope['packet']['gaps']=['source_actor_exit_unobserved']
    if damage=='file-mode':envelope['packet']['file_identity_after'][3]=stat.S_IFREG|0o644
    if damage=='clock':
        rows=[json.loads(line) for line in base64.b64decode(envelope['packet']['recording_base64']).splitlines()]
        rows[-1]['monotonic_ns']=envelope['packet']['exit_between_monotonic_ns'][1]+1
        original(envelope,b''.join(termination_recording.canonical(row) for row in rows))
    facts=armed_exit.project_armed_exit(envelope,config=config,receipt=receipt)['facts']
    assert not facts['independent_pidfd_exit_observed'] and facts['independent_pidfd_exit_collection_gaps']
    assert not facts['cleanup_verified']


@pytest.mark.parametrize('damage',['source','prefix','arm-flags','interval','reader-claims-parser-gap'])
def test_original_source_prefix_ARM_identity_and_interval_gates_still_reject(damage):
    config,receipt,envelope,_=final_frame(ended=True);truncate_own_example(envelope)
    if damage=='source':envelope['source_after_sha256']='0'*64
    if damage=='prefix':
        raw=base64.b64decode(envelope['packet']['recording_base64']);original(envelope,b' '+raw[1:])
    if damage=='arm-flags':
        arm=json.loads(envelope['arm_raw']);arm['first_check_not_exited']=False
        envelope['arm_raw']=canonical_json(arm)+b'\n';envelope['packet']['arm_sha256']=sha256_hex(envelope['arm_raw'])
    if damage=='interval':envelope['packet']['exit_between_monotonic_ns'][0]+=1
    if damage=='reader-claims-parser-gap':envelope['packet']['gaps']=['historical_termination_parser_rejected']
    with pytest.raises(ValueError):armed_exit.project_armed_exit(envelope,config=config,receipt=receipt)


@pytest.mark.parametrize('missing',['raw-original','ARM-and-interval'])
def test_no_missing_original_or_ARM_is_exempted(missing):
    config,receipt,envelope,_=final_frame(ended=True)
    envelope['packet'].update(recording_base64=None,recording_sha256=None,recording_bytes=None)
    if missing=='ARM-and-interval':
        envelope.update(arm_raw=None);envelope['packet'].update(arm_sha256=None,exit_between_monotonic_ns=None)
    facts=armed_exit.project_armed_exit(envelope,config=config,receipt=receipt)['facts']
    assert not facts['independent_pidfd_exit_observed'] and facts['independent_pidfd_exit_collection_gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_normal_worker_role_and_archive_replay_keep_exit_separate_from_release_and_cleanup(tmp_path,monkeypatch,version):
    from test_native_b_normal_episode import example
    cli,kwargs,_,_=example(tmp_path,monkeypatch,version)
    raw=truncate_own_example(kwargs['termination_bundles'][0]['envelope'])
    bundle=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    payloads={normal_episode.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}
    result=normal_episode.replay_normal_startup_files(payloads,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    term=result['review']['facts']['termination_states'][0]
    assert term['independent_same_source_worker_kernel_exit_observed']
    assert not term['same_worker_source_release_and_kernel_exit_observed'] and not term['source_release_returns']
    assert term['original_sha256']==sha256_hex(raw) and not term['resource_reclamation_verified']
    assert 'historical_termination_parser_rejected' in result['observations']['activation_missing']['value']
    assert not result['observations']['activation_scope_complete']['value'] and not result['whole_check_verified']
