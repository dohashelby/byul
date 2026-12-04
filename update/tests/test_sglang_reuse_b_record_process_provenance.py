"""EXAMPLE process originals; no Runtime, namespace entry or store fault."""
from copy import deepcopy
import hashlib

import pytest

from tools import sglang_reuse_b_record_process_provenance as subject
from tools.sglang_reuse_b_record_volume_preflight import verify_mountinfo


def originals():
    status=('Name:\tEXAMPLE\nPid:\t101\nNSpid:\t101\t1\n'
        'Uid:\t10000\t10000\t10000\t10000\nGid:\t10000\t10000\t10000\t10000\nGroups:\t10000\n'
        'NoNewPrivs:\t1\n'+''.join(f'{k}:\t0000000000000000\n' for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')))
    fields=['S']+['0']*18+['98765']+['0']*30
    return {'status':status.encode(),'stat':('101 (EXAMPLE (worker)) '+' '.join(fields)+'\n').encode(),
        'cgroup':b'0::/EXAMPLE-owned-container\n','mountinfo':b'1 0 0:1 / / rw - overlay overlay rw\n',
        'boot_id':b'11111111-2222-3333-4444-555555555555\n','timens_offsets':b'monotonic 0 0\nboottime 0 0\n'}


def nomination(raw):
    ns={'pid':11,'mnt':12,'time':13}
    row=subject.decode_process_originals(raw)
    expected={k:row[k] for k in ('pid','start_ticks','effective_uid','effective_gid','boot_sha256','cgroup_sha256','time_offsets_sha256')}
    return ns,{**expected,'namespace_inodes':ns.copy()}


def test_normalized_privilege_and_identity_facts_are_not_writer_or_transport_authentication():
    raw=originals();ns,expected=nomination(raw);saved=deepcopy((raw,ns,expected))
    row=subject.verify_nominated_process(raw,ns,expected)
    assert row['namespace_pids']==[101,1] and row['nonroot_no_caps_no_new_privs'] is True
    assert row['nominated_identity_matches'] is True
    for key in ('current_Runtime_execution_verified','actual_writer_or_exclusive_writer_verified',
                'capture_transport_authenticated','fault_execution_authorized'):
        assert row[key] is False
    assert row['original_pins']['mountinfo']['sha256']==hashlib.sha256(raw['mountinfo']).hexdigest()
    assert (raw,ns,expected)==saved


@pytest.mark.parametrize('kind',['missing-original','oversize','duplicate-status','bad-uid','wrong-stat-pid','zombie','missing-cap','bad-cap','bad-nspid','bad-nnp'])
def test_malformed_originals_are_not_normalized_into_valid_nomination(kind):
    raw=originals()
    if kind=='missing-original':del raw['mountinfo']
    elif kind=='oversize':raw['status']=b'a'*(64*1024+1)
    elif kind=='duplicate-status':raw['status']+=b'Pid:\t101\n'
    elif kind=='bad-uid':raw['status']=raw['status'].replace(b'Uid:\t10000',b'Uid:\t-1')
    elif kind=='wrong-stat-pid':raw['stat']=raw['stat'].replace(b'101 (',b'102 (',1)
    elif kind=='zombie':raw['stat']=raw['stat'].replace(b')) S ',b')) Z ',1)
    elif kind=='missing-cap':raw['status']=raw['status'].replace(b'CapAmb:\t0000000000000000\n',b'')
    elif kind=='bad-cap':raw['status']=raw['status'].replace(b'CapEff:\t0000000000000000',b'CapEff:\tunknown')
    elif kind=='bad-nspid':raw['status']=raw['status'].replace(b'NSpid:\t101',b'NSpid:\t102')
    else:raw['status']=raw['status'].replace(b'NoNewPrivs:\t1',b'NoNewPrivs:\t2')
    with pytest.raises(ValueError,match='B_RECORD_PROCESS_ORIGINALS_INVALID'):subject.decode_process_originals(raw)


@pytest.mark.parametrize('key',['pid','start_ticks','effective_uid','effective_gid','boot_sha256','cgroup_sha256','time_offsets_sha256','namespace_inodes'])
def test_actual_originals_must_match_independent_nomination(key):
    raw=originals();ns,e=nomination(raw)
    e[key]=e[key]+1 if type(e[key]) is int else ('f'*64 if type(e[key]) is str else {'pid':21,'mnt':22,'time':23})
    with pytest.raises(ValueError,match='B_RECORD_PROCESS_NOMINATION_MISMATCH'):subject.verify_nominated_process(raw,ns,e)


def test_nonzero_capability_or_root_observation_is_retained_without_permission_gate_success():
    raw=originals();raw['status']=raw['status'].replace(b'CapEff:\t0000000000000000',b'CapEff:\t0000000000000002')
    ns,e=nomination(raw)
    row=subject.verify_nominated_process(raw,ns,e)
    assert row['capabilities']['CapEff']==2 and row['nonroot_no_caps_no_new_privs'] is False
    assert row['fault_execution_authorized'] is False


@pytest.mark.parametrize('kind',['saved-uid','fsuid','fsgid','no-new-privs'])
def test_other_credential_slots_and_privilege_transition_controls_are_not_hidden_by_euid(kind):
    raw=originals()
    if kind=='saved-uid':raw['status']=raw['status'].replace(b'Uid:\t10000\t10000\t10000\t10000',b'Uid:\t10000\t10000\t0\t10000')
    elif kind=='fsuid':raw['status']=raw['status'].replace(b'Uid:\t10000\t10000\t10000\t10000',b'Uid:\t10000\t10000\t10000\t0')
    elif kind=='fsgid':raw['status']=raw['status'].replace(b'Gid:\t10000\t10000\t10000\t10000',b'Gid:\t10000\t10000\t10000\t0')
    else:raw['status']=raw['status'].replace(b'NoNewPrivs:\t1',b'NoNewPrivs:\t0')
    ns,e=nomination(raw);row=subject.verify_nominated_process(raw,ns,e)
    assert row['effective_uid']==10000 and row['nonroot_no_caps_no_new_privs'] is False


def capture_with(monkeypatch,first,second,ns,e):
    values=iter([(first,ns),(second,ns)])
    monkeypatch.setattr(subject,'_originals',lambda pid:next(values))
    monkeypatch.setattr(subject.os,'name','posix')
    monkeypatch.setattr(subject.os,'O_NOFOLLOW',0,raising=False)
    return subject.capture_nominated_process(101,expected=e)


def test_before_after_capture_preserves_original_byte_pins_and_allows_scheduler_counters(monkeypatch):
    first=originals();ns,e=nomination(first);second=deepcopy(first)
    second['stat']=second['stat'].replace(b')) S ',b')) R ',1)
    receipt,raw=capture_with(monkeypatch,first,second,ns,e)
    assert receipt['before_original_pins']['stat']!=receipt['after_original_pins']['stat']
    assert raw['before']==first and raw['after']==second
    assert receipt['record_contents_read'] is receipt['file_or_permission_mutation'] is False
    assert receipt['subject']['actual_writer_or_exclusive_writer_verified'] is False


@pytest.mark.parametrize('kind',['groups','capability','mount'])
def test_process_or_mount_changes_are_not_one_stable_capture(monkeypatch,kind):
    first=originals();ns,e=nomination(first);second=deepcopy(first)
    if kind=='groups':second['status']=second['status'].replace(b'Groups:\t10000',b'Groups:\t10000\t10001')
    elif kind=='capability':second['status']=second['status'].replace(b'CapEff:\t0000000000000000',b'CapEff:\t0000000000000002')
    else:second['mountinfo']+=b'2 1 0:2 / /EXAMPLE rw - tmpfs tmpfs rw\n'
    with pytest.raises(ValueError,match='B_RECORD_PROCESS_CHANGED_DURING_CAPTURE'):capture_with(monkeypatch,first,second,ns,e)


def test_producer_bytes_feed_existing_mount_parser_without_new_mount_semantics(monkeypatch):
    first=originals();uid='11111111-2222-3333-4444-555555555555'
    first['mountinfo']+=(f'42 1 259:1 /custom/kubelet/pods/{uid}/volumes/kubernetes.io~empty-dir/runtime-data/obs11-private '
        '/srv/serving/runtime/data rw - ext4 /dev/EXAMPLE rw\n').encode()
    ns,e=nomination(first);receipt,raw=capture_with(monkeypatch,first,deepcopy(first),ns,e)
    result=verify_mountinfo(raw['after']['mountinfo'],pod_uid=uid,volume_name='runtime-data',
        mount_path='/srv/serving/runtime/data',data_dir='/srv/serving/runtime/data',sub_path='obs11-private')
    assert result['current_mount_shape_matches'] is True
    assert result['independent_host_owner_or_writer_census_verified'] is False
    assert receipt['subject']['fault_execution_authorized'] is result['fault_execution_authorized'] is False
