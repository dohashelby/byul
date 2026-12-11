"""Real own Linux socketpair metadata; no payload, engine or connection trial."""
from copy import deepcopy
from pathlib import Path
import os
import socket
import sys
import pytest

from guard.models import Evidence, canonical_json, sha256_hex, load_pack
from guard.executors.base import EvidenceDraft
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from guard.adapters import vllm_worker_security_sensor as helper
from tests.builders import ROOT, T0, environment, policy
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c.channel_peer_agent import collect
from guard_sglang.native_c.channel_peers import (prepare_channel_peers, review_channel_peers,
    attach_channel_peers, review_channel_peer_report, ARTIFACT)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'missing', 'wrong_context', 'wrong_source', 'wrong_attempt', 'missing_artifact', 'bad_target'])
def test_selected_existing_FD_kernel_snapshot_preserves_flags_and_original_Guard_scope(tmp_path, version, state):
    assert sys.platform == 'linux', 'SELECTED_LINUX_SO_PEERCRED_REQUIRED'
    import fcntl
    env = environment(engine={'name': 'sglang', 'version': version}, model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})
    pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['PLT-02']
    pol = policy(pack.ref(), scope={'include': ['PLT-02']}, values={'PLT-02': {
        'protected_unix_paths': [], 'allowed_ipc_uids': [str(os.geteuid())]}})
    plan = select(pack, [env], pol); attempt = 'EXAMPLE-own-kernel-peers'; target = 'a' * 64
    left, right = socket.socketpair()
    try:
        descriptors = sorted([left.fileno(), right.fileno()])
        if state == 'missing': descriptors = [descriptors[0], max(descriptors) + 10000]
        context = helper.context()
        if state == 'wrong_context': context['pid'] += 1000
        assets, prepared = prepare_channel_peers(env=env, context=context,
            network_namespace=os.stat('/proc/self/ns/net').st_ino, session='1' * 32,
            target_sha256=target, plan_sha256=plan.ref().sha256,
            attempt_sha256=sha256_hex(attempt.encode()), selected_fds=descriptors)
        paths = {}
        for name in ('guard_os_security_helpers.py', 'channel_inventory_agent.py'):
            path = tmp_path / name; path.write_bytes(assets[name]); paths[name] = path
        parameters = deepcopy(prepared['input'])
        if state == 'wrong_source': parameters['inventory_source_sha256'] = '0' * 64
        flags = lambda s: (fcntl.fcntl(s.fileno(), fcntl.F_GETFL), fcntl.fcntl(s.fileno(), fcntl.F_GETFD), s.gettimeout())
        before = [flags(s) for s in (left, right)]
        if state in {'wrong_context', 'wrong_source'}:
            with pytest.raises(ValueError): collect(parameters,
                inventory_path=paths['channel_inventory_agent.py'], helper_path=paths['guard_os_security_helpers.py'])
            assert [flags(s) for s in (left, right)] == before
            return
        packet = collect(parameters, inventory_path=paths['channel_inventory_agent.py'], helper_path=paths['guard_os_security_helpers.py'])
        assert [flags(s) for s in (left, right)] == before
        raw = canonical_json(packet); reviewed = review_channel_peers(raw, prepared, env=env)
        assert reviewed['kernel_peer_snapshot_complete'] is (state != 'missing')
        returned = [r for r in reviewed['rows'] if r['read_state'] == 'KERNEL_PEER_RETURNED']
        assert returned and all(r['peer'] == {'pid': os.getpid(), 'uid': os.geteuid(), 'gid': os.getegid()} for r in returned)
        assert not packet['inventory']['peer_UID_or_TLS_verified']
        assert not reviewed['logical_protocol_peer_verified'] and not reviewed['authorization_or_consumption_effect_verified']
        obs = {o.key: {'value': None, 'collected': False} for o in check.required_observations}
        obs['ipc_scope_complete'] = {'value': False, 'collected': True}
        draft = EvidenceDraft(status='COMPLETED', data_origin='EXAMPLE', observations=obs,
            normal_control={'attempted': False, 'succeeded': None}, challenges=[])
        before_obs = deepcopy(draft.observations)
        kwargs = dict(check=check, env=env, policy=pol, plan=plan, attempt_id=attempt + ('-other' if state == 'wrong_attempt' else ''),
            target_sha256='invalid-sha' if state == 'bad_target' else target,
            raw=raw, prepared=prepared, workdir=tmp_path / 'capture')
        if state in {'wrong_attempt', 'bad_target'}:
            with pytest.raises(ValueError): attach_channel_peers(draft, **kwargs)
            assert not draft.artifacts and draft.observations == before_obs
            return
        assert attach_channel_peers(draft, **kwargs) is draft and draft.observations == before_obs
        store = Store(tmp_path / 'store'); put_pack(store, pack.path)
        for obj in (env, pol, plan): store.put(obj)
        artifacts = []
        for a in draft.artifacts:
            if state == 'missing_artifact' and a.name == ARTIFACT: continue
            blob = store.put_artifact(a.path.read_bytes()); artifacts.append({'name': a.name, 'path': blob.path,
                'sha256': blob.sha256, 'bytes': blob.bytes, 'collected_at': T0, 'collector': a.collector})
        evd = Evidence(id='EVD-EXAMPLE-own-kernel-peers', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(), check_id=check.id,
            side='single', environment=env.ref(), execution={'status': draft.status, 'attempt_id': attempt},
            normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal()
        store.put(evd); result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
        report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt); store.put(report)
        if state == 'missing_artifact':
            with pytest.raises(ValueError): review_channel_peer_report(store, report.ref(), evd.ref())
            return
        supplement = review_channel_peer_report(store, report.ref(), evd.ref())
        assert supplement['same_selected_plan_attempt_original_correlated']
        assert supplement['original_security_verdict'] == result.verdicts.security.value != 'PASS'
        assert not supplement['peer_metadata_qualifies_original_ipc_fields'] and not supplement['whole_check_verified']
    finally:
        left.close(); right.close()
