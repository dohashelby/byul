"""Combined boot through existing graph/control consumers; EXAMPLE transport."""
import json

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import ExecStatus, DataOrigin, Verdict, canonical_json, sha256_hex
from tests.builders import evidence
from tests.test_sglang_record_consumers import PACK
from tests.test_sglang_request_identity_collection import setup
from tests.test_sglang_profiler_control import world


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_combined_profiler_controls_keep_full_asset_binding_and_unknown_backend(tmp_path, version):
    env, target, prepared, cfg, values, runner, calls, binding = world(tmp_path, version, combined=True)
    executor = build_executor('profiler_observation', 'kubernetes', {'profiler_observation': cfg,
        '_kubernetes_target_sha256': values['profiler_target_sha256']}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-14'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert len(calls['http']) == 8 and calls['records'] == 1
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['source_before']['asset_comparison']['private_file_count'] == 3
    assert summary['native']['projection']['session'] == prepared['profiler']['session']
    assert summary['actual_backend_collection_stopped_verified'] is False
    observed = evidence(check_id='LIF-14', observations=_normalize(PACK.checks['LIF-14'], draft)['observations'])
    assert RuleTableJudge().judge(PACK.checks['LIF-14'], observed, PACK.checks['LIF-14'].judge.params, {}).verdicts['security'] == Verdict.UNKNOWN
    assert binding['files']['profiler_prepared_sha256'] == sha256_hex(canonical_json(prepared))


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('damage', [None, 'key-before', 'key-after', 'source-before', 'source-after', 'owner-after', 'prepared-after'])
def test_graph_requires_combined_receipt_and_all_private_metadata(tmp_path, version, damage):
    env, target, prepared, _, _, fallback, calls = setup(tmp_path, version, 'req12', damage=damage)
    target_path, prepared_path = tmp_path / 'target-combined.json', tmp_path / 'combined.json'
    target_path.write_bytes(canonical_json(target))
    prepared_path.write_bytes(canonical_json(prepared))

    def runner(argv, **kwargs):
        result = fallback(argv, **kwargs)
        if damage == 'prepared-after' and 'logs' in argv:
            changed = dict(prepared)
            changed['runtime_qualified'] = True
            prepared_path.write_bytes(canonical_json(changed))
        if damage == 'owner-after' and calls['logs'] and 'get' in argv and 'engine-pod' in argv:
            document = json.loads(result['stdout_bytes'])
            document['metadata']['uid'] = 'EXAMPLE-replaced-after-boot-log'
            result['stdout_bytes'] = canonical_json(document)
        return result

    cfg = {'target': str(target_path), 'prepared': str(prepared_path), 'normal_graph_capture_only': True}
    executor = build_executor('engine_sensor', 'kubernetes', {'engine_sensor': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    executor.runner = runner
    executor.prepared_normal_graph_capture(PACK.checks['REQ-20'], env, {})
    draft = executor.run(PACK.checks['REQ-20'], env, {}, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == (ExecStatus.ABORTED if damage else ExecStatus.COMPLETED)
    assert draft.data_origin == DataOrigin.EXAMPLE
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['prepared_sha256'] == sha256_hex(canonical_json(prepared))
    assert draft.observations['engine_sensor_violation'].collected is False
    if not damage:
        assert summary['observation']['capture_report_observed'] is True
        assert len(summary['bootstrap_asset_comparisons']) == 2
        assert all(row['private_file_count'] == 3 for row in summary['bootstrap_asset_comparisons'])
    else:
        assert summary['observation'] is None


def test_combined_graph_without_prepared_and_legacy_mode_with_prepared_are_rejected(tmp_path):
    from guard.executors.kubernetes_normal_graph_capture import KubernetesNormalGraphCaptureExecutor
    from guard.configuration import validate_requested_config
    env, target, prepared, _, _, _, _ = setup(tmp_path, '0.5.23', 'req12')
    target_path = tmp_path / 'target-combined.json'
    target_path.write_bytes(canonical_json(target))
    cfg = {'normal_graph_capture_only': True, 'target': str(target_path)}
    executor = build_executor('engine_sensor', 'kubernetes', {'engine_sensor': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version='0.5.23')
    with pytest.raises(ValueError, match='SOURCE_UNVERIFIED'):
        executor.prepared_normal_graph_capture(PACK.checks['REQ-20'], env, {})
    cfg['prepared'] = str(tmp_path / 'combined.json')
    validate_requested_config({'executors': {'engine_sensor': 'kubernetes'},
        'engine_sensor': cfg, 'check_config': {'REQ-20': {'normal_graph_capture_only': True}}})
    with pytest.raises(ValueError, match='SCOPE_INVALID'):
        KubernetesNormalGraphCaptureExecutor(cfg).validate_policy(PACK.checks['REQ-20'], {})
