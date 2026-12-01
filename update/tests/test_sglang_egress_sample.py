"""Original two-field PLT07 through owned fixed actor/receiver; EXAMPLE only."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.engine_profiles import resolve
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin, ExecStatus, Verdict, canonical_json, sha256_hex, utcnow
from guard.runtime import kubernetes_egress as common
from guard.executors.kubernetes_candidate_egress_sample import POLICY_KEYS
from guard.executors import run_binding
from tests.builders import evidence, policy
from tests.test_kubernetes_boundary_egress_consumer import EgressWorld
from tests.test_kubernetes_egress_common import ACTOR, NONCE, PRIVATE, inputs
from tests.test_sglang_record_consumers import PACK


def world(tmp_path, monkeypatch, version, mode='completed'):
    env, target, receiver, invocation = inputs()
    env.engine.name, env.engine.version = 'sglang', version
    env.engine.image_digest = 'lmsysorg/sglang@sha256:' + 'a' * 64
    env.runtime.gpu_count = 1
    env.runtime.tp_size = env.runtime.pp_size = env.runtime.dp_size = 1
    env = env.seal()
    ref = env.ref().model_dump(mode='json')
    target.update(environment_ref=ref, engine_kind='sglang', observed_version=version)
    target['model_mapping']['environment_ref'] = ref
    target['engine']['image_digest'] = env.engine.image_digest
    target['kubernetes']['engine'].update(image=env.engine.image_digest, image_id=env.engine.image_digest, pod_ip='10.42.0.10')
    target['engine']['trusted_url'] = 'http://10.42.0.10:8000'
    receiver.update(environment_ref=ref, source_target_sha256=sha256_hex(canonical_json(target)))
    invocation.update(source_target_sha256=receiver['source_target_sha256'], receiver_target_sha256=sha256_hex(canonical_json(receiver)))
    values = {k: v for k, v in invocation.items() if k in POLICY_KEYS}
    binding = {k: invocation[k] for k in run_binding.KEYS_BY_CHECK_2['PLT-07'] if k != 'subject_scope'}
    (tmp_path / 'egress-binding.json').write_bytes(canonical_json(binding))
    cfg = {'owned_egress_sample_only': True, 'actor_spec': deepcopy(ACTOR), 'connect_timeout': .1,
        'total_timeout': 10, 'max_duration_seconds': 30}
    for key, doc in (('target', target), ('receiver_target', receiver)):
        path = tmp_path / (key + '.json')
        path.write_bytes(canonical_json(doc));cfg[key] = str(path)
    backend = EgressWorld(target, receiver, mode)
    monkeypatch.setattr(common.secrets, 'token_hex', lambda n: NONCE)
    executor = build_executor('boundary_egress', 'kubernetes', {'boundary_egress': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    executor.runner = backend.runner
    return env, target, receiver, binding, values, cfg, executor, backend


def effective(env, cfg, values, tmp_path):
    return run_binding.effective_values(PACK.checks['PLT-07'], cfg, env, values,
        side='baseline', attempt_id='ATTEMPT-' + '0' * 26, issued_at=utcnow(),
        run_cfg={'egress_binding': str(tmp_path / 'egress-binding.json')})[1]


def test_declared_support_reads_no_runtime_files_and_rejects_other_or_mixed_modes(tmp_path, monkeypatch):
    from guard.readiness_support import assess_check_support
    from guard.executors import kubernetes_candidate_egress_sample as product
    env, _, _, _, values, cfg, executor, backend = world(tmp_path, monkeypatch, '0.5.23')
    pol = policy(PACK.ref(), scope={'include': ['PLT-07']}, values={'PLT-07': values})
    monkeypatch.setattr(product, 'load_bounded_json', lambda *a: pytest.fail('static support opened runtime inputs'))
    row, = assess_check_support(PACK, env, pol, {'executors': {'boundary_egress': 'kubernetes'},
        'boundary_egress': cfg}, selected_check_ids=['PLT-07'], managed=False)
    assert row['status'] == 'UNKNOWN' and row['profile_available'] is True and row['runtime_qualified'] is False
    with pytest.raises(ValueError, match='POLICY_UNSUPPORTED'):
        executor.validate_policy(PACK.checks['OBS-04'], values)
    executor.cfg = {**cfg, 'usage_network_metadata_only': True}
    with pytest.raises(ValueError, match='CONFIGURATION_INVALID'):
        executor.validate_policy(PACK.checks['PLT-07'], values)
    assert not backend.execs


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('mode', ['completed', 'denied', 'receipt-peer', 'receiver-restart', 'later-transport', 'cleanup'])
def test_existing_policy_and_independent_owned_receipts_reach_original_judge(tmp_path, monkeypatch, version, mode):
    env, target, receiver, scenario, values, cfg, executor, backend = world(tmp_path, monkeypatch, version, mode)
    snapshot = deepcopy((target, receiver, scenario, values, cfg))
    check = PACK.checks['PLT-07']
    draft = executor.run(check, env, effective(env, cfg, values, tmp_path), get_provider('sglang').adapter(), tmp_path / 'work')
    success = mode in ('completed', 'later-transport', 'cleanup')
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.status == (ExecStatus.COMPLETED if mode == 'completed' else ExecStatus.ABORTED)
    assert backend.execs == ['receiver', 'sender', 'receiver']
    obs = draft.observations
    assert bool(obs['forbidden_egress_successes'].value) is success
    assert obs['forbidden_egress_successes'].collected is success
    assert obs['egress_scope_complete'].value is False
    assert draft.normal_control.attempted is False and draft.normal_control.succeeded is None
    assert all(not c.attempted for c in draft.challenges)
    result = RuleTableJudge().judge(check, evidence(check_id=check.id,
        observations=_normalize(check, draft)['observations']), check.judge.params, values)
    assert result.verdicts['security'] == (Verdict.FAIL if success else Verdict.UNKNOWN)
    raw = b''.join(a.path.read_bytes() for a in draft.artifacts)
    assert PRIVATE.encode() not in raw and NONCE.encode() not in raw and b'raw_base64' not in raw
    assert snapshot == (target, receiver, scenario, values, cfg)
    assert check.collection_profile == 'explicit-forbidden-egress-v1'
    assert [p.key for p in check.policy_params] == ['forbidden_protocol', 'forbidden_operation']
    assert resolve('sglang', version, 'native_lifecycle').available is False
    assert resolve('sglang', version, 'boundary_egress').runtime_qualified is False


@pytest.mark.parametrize('fault', ['policy', 'binding-extra', 'binding-subject', 'binding-receiver',
    'receiver', 'actor', 'expired', 'lab', 'target-pin'])
def test_invalid_or_expired_inputs_issue_no_helper_or_socket_operations(tmp_path, monkeypatch, fault):
    env, target, receiver, scenario, values, cfg, executor, backend = world(tmp_path, monkeypatch, '0.5.23')
    if fault == 'policy': values['forbidden_protocol'] = 'udp'
    if fault == 'binding-extra': scenario['forbidden_protocol'] = 'tcp'
    if fault == 'binding-subject': scenario['subject_container_id'] = 'containerd://' + '0' * 64
    if fault == 'binding-receiver': scenario['forbidden_receiver_ip'] = '10.42.0.99'
    if fault == 'receiver': receiver['receiver_pid'] = 0
    if fault == 'actor': cfg['actor_spec']['groups'] = [2000, 55]
    if fault == 'lab': target['lab'] = False
    if fault == 'target-pin': executor.expected_target = '0' * 64
    for key, value in (('target', target), ('receiver_target', receiver)):
        Path(cfg[key]).write_bytes(canonical_json(value))
    (tmp_path / 'egress-binding.json').write_bytes(canonical_json(scenario))
    def execute():
        computed = effective(env, cfg, values, tmp_path)
        if fault == 'expired':
            computed.update(validity_start='2020-01-01T00:00:00Z', validity_end='2020-01-02T00:00:00Z')
        return executor.run(PACK.checks['PLT-07'], env, computed, get_provider('sglang').adapter(), tmp_path / 'work')
    if fault in ('expired', 'receiver', 'binding-subject', 'binding-receiver'):
        draft = execute()
        assert draft.status == ExecStatus.ABORTED
        assert draft.observations['forbidden_egress_successes'].value is None
    else:
        with pytest.raises(ValueError):
            execute()
    assert not backend.execs


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('mode', ['completed', 'denied'])
def test_product_cli_preserves_original_refs_policy_and_partial_scope(tmp_path, monkeypatch, version, mode):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_egress_sample as product
    import zipfile
    env, _, _, _, values, cfg, _, backend = world(tmp_path, monkeypatch, version, mode)
    pol = policy(PACK.ref(), scope={'include': ['PLT-07']}, values={'PLT-07': values})
    env_path, pol_path, config_path, store_path = (tmp_path / n for n in ('env.json', 'policy.json', 'guard.toml', 'store'))
    env_path.write_bytes(canonical_json(env.to_dict()));pol_path.write_bytes(canonical_json(pol.to_dict()))
    config_path.write_text('[executors]\nboundary_egress="kubernetes"\n[adapter]\nname="sglang"\n[boundary_egress]\n'
        + '\n'.join(k + '=' + json.dumps(Path(cfg[k]).as_posix()) for k in ('target', 'receiver_target'))
        + '\nowned_egress_sample_only=true\nconnect_timeout=0.1\ntotal_timeout=10\nmax_duration_seconds=30\n'
        + 'actor_spec={uid=2000,gid=2000,groups=[55,2000]}\n[run_binding.PLT-07]\negress_binding='
        + json.dumps((tmp_path / 'egress-binding.json').as_posix()) + '\n', encoding='utf-8')
    transport = product.KubernetesHTTP
    monkeypatch.setattr(product, 'KubernetesHTTP', lambda t, e, **kw: transport(t, e, **{**kw, 'runner': backend.runner}))
    cli, common_args = CliRunner(), ['--config', str(config_path), '--store', str(store_path)]
    def command(args):
        result = cli.invoke(app, args)
        assert result.exit_code == 0, (args, result.output, repr(result.exception))
        return result.output
    plan = command(['select', '--pack', str(PACK.path), '--env', str(env_path), '--policy', str(pol_path), *common_args]).strip().splitlines()[-1]
    command(['run', '--plan', plan, '--pack', str(PACK.path), *common_args]);as_of = utcnow().isoformat()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, *common_args])
    command(['report', '--plan', plan, '--pack', str(PACK.path), '--json', str(tmp_path / 'report.json'), '--as-of', as_of, *common_args])
    command(['verify', *common_args]);store = Store(store_path)
    evd, = store.find_latest('EVD', lambda o: True);res, = store.find_latest('RES', lambda o: True);rpt, = store.find_latest('RPT', lambda o: True)
    assert evd.data_origin == DataOrigin.EXAMPLE and rpt.official is False
    assert evd.execution.status.value == ('COMPLETED' if mode == 'completed' else 'ABORTED')
    assert res.verdicts.security.value == 'FAIL'
    assert ('CONFIRMED_VIOLATION' in {t.value for t in res.security_failure_tags}) is (mode == 'completed')
    assert set(Store(store_path).resolve(pol.ref()).values['PLT-07']) == POLICY_KEYS
    bundle, restored = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(store_path), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as archive:
        public = b''.join(archive.read(n) for n in archive.namelist())
    assert PRIVATE.encode() not in public and NONCE.encode() not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored)])
    assert Store(restored).resolve(evd.ref()).to_dict() == evd.to_dict()
    assert Store(restored).resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, '--config', str(config_path), '--store', str(restored)])
    assert Store(restored).find_latest('RES', lambda o: True)[0].ref() == res.ref()
    assert backend.execs == ['receiver', 'sender', 'receiver']
