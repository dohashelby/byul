"""Actual worker permission records bound to the unchanged PLT-01 observation contract."""
from copy import deepcopy
from pathlib import Path
import json
import sys
import pytest

from guard.models import Evidence, canonical_json, sha256_hex, load_pack
from guard.executors.base import EvidenceDraft
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, T0, environment, policy
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c.permission_effects import (prepare_permission_effects, review_permission_effects,
    permission_factory, project_observations)
from guard_sglang.native_c.permission_bound_execution import (bound_permission_executor,
    review_bound_permission_report, ARTIFACT)
from guard_sglang.native_c.worker_permission_binding import (project, load_inputs, bind_pins,
    prepare_worker_permission, review_worker_permission, REQUIRED_INPUTS, ROSTER_SCHEMA, LAUNCH_SCHEMA,
    HOST_SCHEMA, RECORD_SCHEMA)
from test_native_c_permission_effects import example


def env_for(version='0.5.23'):
    return environment(engine={'name': 'sglang', 'version': version}, model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})


def context(rank=0, **overrides):
    value = {'pid': 1000 + rank, 'start_ticks': 2000 + rank, 'uid_effective': 1000, 'gid_effective': 1000,
        'cap_eff': '0', 'pid_namespace_inode': 10, 'mount_namespace_inode': 11, 'time_namespace_inode': 12,
        'time_offsets_sha256': 'a' * 64, 'mountinfo_sha256': 'b' * 64, 'boot_sha256': 'c' * 64}
    value.update(overrides)
    return value


def namespaces(ctx=None):
    ctx = ctx or context()
    return {'pid': ctx['pid_namespace_inode'], 'mnt': ctx['mount_namespace_inode'],
        'net': 13, 'time': ctx['time_namespace_inode'], 'user': 14, 'ipc': 15, 'uts': 16, 'cgroup': 17}


def record(rank=0, *, whole_device=True, **overrides):
    ctx = context(rank)
    value = {'schema': RECORD_SCHEMA, 'session': 'd' * 32, 'rank': rank, 'expected_ranks': [0],
        'input_sha256': 'e' * 64, 'helper_sha256': 'f' * 64, 'agent_sha256': '1' * 64,
        'context': ctx, 'namespaces': namespaces(ctx), 'supplementary_groups': [],
        'started_ns': 100, 'finished_ns': 200,
        'sentinel_paths': ['/guard-security-allowed', '/guard-security-denied'],
        'permission_paths': ['/models', '/tmp'],
        'sentinel_results': {'/guard-security-allowed': 'denied', '/guard-security-denied': 'denied'},
        'write_results': {'/models': 'denied', '/tmp': 'denied'},
        'exec_candidates': [{'path': '/tmp', 'filesystem': 'tmpfs'}],
        'exec_write_results': {'/tmp': 'denied'},
        'mounts': [{'path': '/', 'read_only': False, 'noexec': False, 'filesystem': 'overlay'},
            {'path': '/proc', 'read_only': False, 'noexec': True, 'filesystem': 'proc'},
            {'path': '/tmp', 'read_only': False, 'noexec': False, 'filesystem': 'tmpfs'}],
        'device_fds': ['/dev/nvidia0'],
        'device_scan': {'reviewed': [{'path': '/dev/null', 'node': {'kind': 'char', 'mode': 0o666, 'uid': 0,
                'gid': 0, 'rdev': 259, 'acl': 'absent'}, 'outcome': 'denied', 'mode_read_allowed': True}],
            'node_count': 3, 'unreviewed': {'dac_accessible': [], 'dac_privileged': [], 'acl_unresolved': [],
                'counts': [0, 0, 0]}, 'dac_override_or_read_search_effective': False,
            'whole_device_scope_verified': whole_device,
            'scope': 'metadata device-node enumeration plus reviewed read-only open; no read/write/ioctl'},
        'scope': 'selected worker process self-observation; environment values are never read',
        'producer_authenticated': False, 'worker_role_authenticated': False,
        'whole_permission_scope_verified': False, 'whole_check_verified': False}
    value.update(overrides)
    return value


def roster(rows=None, *, complete=True):
    rows = rows or [context()]
    return {'schema': ROSTER_SCHEMA, 'source_sha256': '2' * 64, 'complete': complete,
        'boot_sha256': 'c' * 64, 'processes': [{'rank': index, 'pid': ctx['pid'],
            'start_ticks': ctx['start_ticks'], 'uid_effective': ctx['uid_effective'],
            'cap_eff': ctx['cap_eff'], 'pid_namespace_inode': ctx['pid_namespace_inode'],
            'mount_namespace_inode': ctx['mount_namespace_inode']} for index, ctx in enumerate(rows)]}


def launch(env, *, privileged=False):
    return {'schema': LAUNCH_SCHEMA, 'environment_sha256': env.ref().sha256, 'source_sha256': '3' * 64,
        'privileged': privileged, 'read_only_rootfs': False, 'cap_add': [], 'cap_drop': [],
        'host_namespaces': [], 'devices': ['/dev/nvidia0:/dev/nvidia0:rwm']}


def host(*, boot='c' * 64):
    return {'schema': HOST_SCHEMA, 'boot_sha256': boot, 'source_sha256': '4' * 64,
        'namespaces': {'pid': 1, 'mnt': 2, 'net': 3, 'time': 4, 'user': 5, 'ipc': 6, 'uts': 7, 'cgroup': 8}}


def test_missing_roster_launch_host_device_scope_keeps_scan_incomplete_with_exact_inputs():
    env = env_for()
    binding = project(env=env, records=[record()])
    assert binding['worker_records_complete']
    assert not binding['process_scan_complete'] and not binding['permission_scan_complete']
    assert binding['observations']['capabilities_effective'] == {'value': [], 'collected': True}
    assert binding['observations']['sentinel_results']['value'] == {
        '/guard-security-allowed': 'denied', '/guard-security-denied': 'denied'}
    assert binding['observations']['exec_writable_mounts'] == {'value': [], 'collected': True}
    assert not binding['observations']['devices']['collected']
    assert not binding['observations']['host_namespaces']['collected']
    assert binding['missing'] == [REQUIRED_INPUTS[1], REQUIRED_INPUTS[2], REQUIRED_INPUTS[3], REQUIRED_INPUTS[5]]
    assert binding['worker_role_authenticated'] is False and binding['whole_check_verified'] is False


def test_complete_actual_worker_binding_closes_scan_without_promoting_worker_authority():
    env = env_for()
    binding = project(env=env, records=[record()], roster=roster(), launch=launch(env), host=host())
    assert binding['worker_roster_bound'] and binding['launch_permissions_bound'] and binding['host_namespace_bound']
    assert binding['device_scope_complete'] and binding['permission_scan_complete']
    assert binding['observations']['process_scan_complete'] == {'value': True, 'collected': True}
    assert binding['observations']['permission_scan_complete'] == {'value': True, 'collected': True}
    assert binding['observations']['privileged'] == {'value': False, 'collected': True}
    assert binding['observations']['devices']['value'] == ['/dev/nvidia0:/dev/nvidia0:rwm']
    assert binding['observations']['host_namespaces'] == {'value': [], 'collected': True}
    assert binding['observations']['root_uid_present'] == {'value': False, 'collected': True}
    assert binding['worker_role_authenticated'] is False and binding['producer_authenticated'] is False
    assert binding['whole_permission_scope_verified'] is False


@pytest.mark.parametrize('state', ['roster_env', 'launch_env', 'rank_missing', 'claimed_producer'])
def test_forged_or_inconsistent_worker_inputs_are_rejected(state):
    env = env_for()
    rows = [record()]
    kwargs = dict(roster=roster(), launch=launch(env), host=host())
    if state == 'roster_env':
        kwargs['roster']['processes'][0]['environment_names'] = ['SECRET']
    elif state == 'launch_env':
        kwargs['launch']['environment_sha256'] = '0' * 64
    elif state == 'rank_missing':
        rows = []
    elif state == 'claimed_producer':
        rows = [record(producer_authenticated=True)]
    with pytest.raises(ValueError):
        project(env=env, records=rows, **kwargs)


@pytest.mark.parametrize('state', ['device_accessible', 'device_privileged', 'sentinel_error', 'device_acl',
    'roster_pid', 'roster_partial'])
def test_partial_device_sentinel_or_roster_scope_keeps_the_scan_open(state):
    env = env_for()
    rows = [record(whole_device=False)]
    kwargs = dict(roster=roster(), launch=launch(env), host=host())
    if state == 'device_accessible':
        rows[0]['device_scan']['unreviewed']['dac_accessible'] = ['/dev/mem']
    elif state == 'device_privileged':
        rows[0]['device_scan']['unreviewed']['dac_privileged'] = ['/dev/mem']
    elif state == 'device_acl':
        rows[0]['device_scan']['unreviewed']['acl_unresolved'] = ['/dev/mem']
    elif state == 'sentinel_error':
        rows = [record()]
        rows[0]['sentinel_results']['/guard-security-denied'] = 'error'
    elif state == 'roster_pid':
        kwargs['roster'] = roster([context(pid=9999)])
    elif state == 'roster_partial':
        kwargs['roster'] = roster(complete=False)
    binding = project(env=env, records=rows, **kwargs)
    if state in {'roster_pid', 'roster_partial'}:
        assert not binding['worker_roster_bound'] and not binding['process_scan_complete']
    elif state != 'sentinel_error':
        assert not binding['device_scope_complete']
    else:
        assert binding['device_scope_complete']
    assert not binding['permission_scan_complete']
    assert not binding['observations']['permission_scan_complete']['value']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_pinned_worker_originals_round_trip_and_tamper_rejection(tmp_path, version):
    env = env_for(version)
    bodies = {'worker-permission-rank-0.json': canonical_json(record()),
        'worker-process-roster.json': canonical_json(roster()),
        'container-launch-permissions.json': canonical_json(launch(env)),
        'host-namespace-reference.json': canonical_json(host())}
    worker = {'records': []}
    for name, raw in bodies.items():
        path = tmp_path / name; path.write_bytes(raw)
        entry = {'path': str(path), 'sha256': sha256_hex(raw)}
        if name.startswith('worker-permission'):
            worker['records'].append(entry)
        elif name.startswith('worker-process'):
            worker['roster'] = entry
        elif name.startswith('container-launch'):
            worker['launch'] = entry
        else:
            worker['host_namespaces'] = entry
    loaded, pins = load_inputs(worker, env=env)
    assert set(loaded) == set(bodies) and pins['records'][0]['name'] == 'worker-permission-rank-0.json'
    binding = bind_pins(pins, loaded, env=env)
    assert binding['permission_scan_complete']
    tampered = dict(loaded); tampered['host-namespace-reference.json'] = canonical_json(host(boot='0' * 64))
    with pytest.raises(ValueError):
        bind_pins(pins, tampered, env=env)
    changed = deepcopy(pins); changed['records'][0]['sha256'] = '9' * 64
    with pytest.raises(ValueError):
        bind_pins(changed, loaded, env=env)


def test_worker_permission_preparation_and_recording_contract_are_pinned():
    env = env_for()
    ctx = context()
    assets, prepared = prepare_worker_permission(env=env, context=ctx, session='d' * 32, rank=0,
        sentinel_paths=['/guard-security-allowed', '/guard-security-denied'],
        permission_paths=['/models', '/tmp'], reviewed_device_paths=['/dev/null'])
    assert prepared['input']['expected_ranks'] == [0]
    assert prepared['assets']['worker-permission-agent.py']['sha256'] == sha256_hex(assets['worker-permission-agent.py'])
    raw = canonical_json(record(input_sha256=sha256_hex(canonical_json(prepared['input'])),
        helper_sha256=prepared['assets']['guard_os_security_helpers.py']['sha256'],
        agent_sha256=prepared['assets']['worker-permission-agent.py']['sha256']))
    value = review_worker_permission(raw, prepared, env=env)
    assert value['rank'] == 0 and value['session'] == 'd' * 32
    changed = dict(record(input_sha256=sha256_hex(canonical_json(prepared['input'])),
        helper_sha256=prepared['assets']['guard_os_security_helpers.py']['sha256'],
        agent_sha256=prepared['assets']['worker-permission-agent.py']['sha256']), input_sha256='0' * 64)
    with pytest.raises(ValueError, match='RECORD_CHANGED'):
        review_worker_permission(canonical_json(changed), prepared, env=env)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_worker_bound_executor_and_original_graph_accept_only_recomputed_observations(tmp_path, version):
    env, old_policy, _, old, value = example(version)
    pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['PLT-01']
    pol = policy(pack.ref(), scope={'include': ['PLT-01']}, values=deepcopy(old_policy.values))
    plan = select(pack, [env], pol); attempt = 'EXAMPLE-worker-bound-permission'; target = 'f' * 64
    worker_files = {'worker-permission-rank-0.json': canonical_json(record())}
    cfg_worker = {'records': []}
    for name, raw in worker_files.items():
        path = tmp_path / name; path.write_bytes(raw); cfg_worker['records'].append({'path': str(path), 'sha256': sha256_hex(raw)})
    for name, payload in (('worker-process-roster.json', roster()), ('container-launch-permissions.json', launch(env)),
            ('host-namespace-reference.json', host())):
        raw = canonical_json(payload); path = tmp_path / name; path.write_bytes(raw)
        cfg_worker[{'worker-process-roster.json': 'roster', 'container-launch-permissions.json': 'launch',
            'host-namespace-reference.json': 'host_namespaces'}[name]] = {'path': str(path), 'sha256': sha256_hex(raw)}
    _, prepared = prepare_permission_effects(env=env, policy=pol, inputs=old['input'], target_sha256=target,
        plan_sha256=plan.ref().sha256, attempt_sha256=sha256_hex(attempt.encode()), worker=cfg_worker)
    cfg = {'profile': 'sglang-owned-permission-effects/1', 'worker': cfg_worker}
    for name, body in {'prepared': canonical_json(prepared), 'original': canonical_json(value), 'policy': canonical_json(pol.to_dict())}.items():
        path = tmp_path / (name + '.json'); path.write_bytes(body)
        cfg[name] = str(path); cfg[name + '_sha256'] = sha256_hex(body)
    executor = bound_permission_executor(cfg, plan=plan, attempt_id=attempt, target_sha256=target)
    draft = executor.run(check, env, pol.values['PLT-01'], None, tmp_path / 'capture')
    assert draft.data_origin.value == 'EXAMPLE'
    assert draft.observations['permission_scan_complete'].value is True
    assert draft.observations['process_scan_complete'].value is True
    assert draft.observations['devices'].collected and draft.observations['privileged'].collected
    assert not draft.observations['functional_probe_results'].collected
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        body = a.path.read_bytes(); blob = store.put_artifact(body)
        artifacts.append({'name': a.name, 'path': blob.path, 'sha256': blob.sha256, 'bytes': blob.bytes,
            'collected_at': T0, 'collector': a.collector})
    evd = Evidence(id='EVD-EXAMPLE-worker-bound-permission', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(),
        check_id=check.id, side='single', environment=env.ref(), execution={'status': draft.status, 'attempt_id': attempt},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations,
        artifacts=artifacts).seal()
    store.put(evd); result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
    report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt); store.put(report)
    review = review_bound_permission_report(store, report.ref(), evd.ref())
    assert review['permission_observation_projection']['permission_scan_complete']['value'] is True
    assert review['worker_permission_binding']['permission_scan_complete']
    assert not review['worker_or_capture_authority_verified'] and not review['whole_check_verified']


def test_real_worker_producer_contract_without_environment_values():
    if sys.platform != 'linux':
        pytest.skip('SELECTED_LINUX_WORKER_SELF_OBSERVATION_REQUIRED')
    from guard.adapters import vllm_worker_security_sensor as helper
    from guard_sglang.native_c.worker_permission_agent import collect
    env = env_for()
    assets, prepared = prepare_worker_permission(env=env, context=helper.context(), session='a' * 32, rank=0,
        sentinel_paths=['/guard-security-denied'], permission_paths=['/tmp'],
        reviewed_device_paths=['/dev/null', '/dev/guard-missing-device'])
    produced = collect(prepared['input'], Path(helper.__file__))
    assert produced['schema'] == RECORD_SCHEMA
    assert 'environment' not in produced and 'environment_names' not in produced
    assert produced['context']['pid'] == __import__('os').getpid()
    assert produced['rank'] == 0 and produced['expected_ranks'] == [0]
    assert produced['device_scan']['reviewed'][0]['outcome'] in {'denied', 'succeeded'}
    assert produced['device_scan']['reviewed'][1]['outcome'] == 'absent'
    reviewed = review_worker_permission(canonical_json(produced), prepared, env=env)
    assert reviewed['agent_sha256'] == prepared['assets']['worker-permission-agent.py']['sha256']
    binding = project(env=env, records=[produced], roster={**roster([produced['context']]),
            'boot_sha256': produced['context']['boot_sha256']},
        launch=launch(env), host={'schema': HOST_SCHEMA, 'boot_sha256': produced['context']['boot_sha256'],
            'source_sha256': '4' * 64, 'namespaces': produced['namespaces']})
    assert binding['worker_records_complete'] and binding['process_scan_complete']
    # A reviewed device list that does not cover every reachable node keeps the
    # whole-device scope open; the observation must not be upgraded by this run.
    if not produced['device_scan']['whole_device_scope_verified']:
        assert not binding['permission_scan_complete']
