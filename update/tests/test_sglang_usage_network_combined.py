"""Same-boot independent usage/network sinks; no actual audit/engine/GPU run."""
import json
import types
from copy import deepcopy

import pytest

from guard.adapters.sglang_combined_preparation import candidate_session, validate_session
from guard.adapters.sglang_usage_network_sensor import TRACE
from tests.test_sglang_combined_bootstrap import fixture, loaded, HTTP_SOURCE
from tests.test_sglang_usage_network import NATIVE


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('closed', [(), ('usage-obs04',), ('usage-obs05', 'usage-plt07'),
    ('usage-obs04', 'usage-obs05', 'usage-plt07')])
def test_one_native_exec_separate_field_hmacs_seals_and_existing_asgi(monkeypatch, tmp_path, version, closed):
    module, assets, private, receipt, bases, writers, _ = fixture(monkeypatch, version,
        closed=closed, include_usage_network=True)
    module.install()
    module.install()
    assert len(bases) == 7 and len(private) == 6 and len(assets) == 20
    assert receipt['schema'] == 'guard-sglang-combined-candidate-session/5'
    trace = loaded(monkeypatch, module, tmp_path, TRACE, b'EXECUTIONS=1\n' + NATIVE, bases)
    trace.RESULT = object()
    assert trace.EXECUTIONS == 1
    assert trace.fastapi_telemetry_disabled_kwargs() == {'telemetry': {'tracing': False, 'metrics': False, 'logs': False}}
    obj = trace.TraceReqContext()
    values = {'field': object()}
    assert obj.trace_set_root_attrs(values) is trace.RESULT and obj.received is values
    fingerprints = []
    for slot in ('obs04', 'obs05', 'plt07'):
        name = 'usage-' + slot
        if name in closed:
            assert module._USAGE_OBSERVERS[slot]._BASE.SESSION_SEALED is True
            assert module._USAGE_OBSERVERS[slot]._AUDIT_CALLBACK is None
        else:
            calls = [p for e, p in writers[name].events if e == 'SG_USAGE_CALL' and p['phase'] == 'RETURN']
            assert len(calls) == 2 and all(not p['send_or_receipt_verified'] for p in calls)
            fingerprints.extend(p['field_hmac_sha256'][0] for p in calls if p['point'].startswith('TraceReqContext.'))
    assert len(set(fingerprints)) == len(fingerprints)
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    assert module._APP_READY and len(http.app.user_middleware) == 3
    assert receipt['runtime_qualified'] is receipt['gpu_execution'] is receipt['whole_check_complete'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_full_v5_receipt_binds_all_optional_sessions_without_claiming_usage_scope(version):
    assets, private, receipt = candidate_session(version, include_log_integrity=True, include_initialization=True,
        initialization_delay={'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 120000}, include_usage_network=True)
    assert validate_session(json.loads(json.dumps(receipt, sort_keys=True))) == assets
    assert len(assets) == 28 and len(private) == 8
    assert len({row['sha256'] for row in receipt['private_files'].values()}) == 8
    assert len({row['session'] for row in receipt['usage_network'].values()}) == 3
    for mode in ('session', 'key', 'slot', 'missing', 'schema'):
        changed = deepcopy(receipt)
        if mode == 'session': changed['usage_network']['obs04']['session'] = receipt['profiler']['session']
        elif mode == 'key': changed['private_files']['usage-network-obs04-key.json']['sha256'] = '0' * 64
        elif mode == 'slot': changed['usage_network']['obs04']['slot'] = 'obs05'
        elif mode == 'missing': del changed['usage_network']['obs04']
        else: changed['schema'] = 'guard-sglang-combined-candidate-session/4'
        with pytest.raises(ValueError): validate_session(changed)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_all_optional_observers_preserve_engine_privacy_and_source_requirement_union(tmp_path, monkeypatch, version):
    from tests.test_sglang_initialization_combined import ENGINE
    from tests.test_sglang_graph_capture import inputs
    from guard.adapters.engine_provider import get_provider
    module, assets, private, receipt, bases, writers, _ = fixture(monkeypatch, version,
        include_usage_network=True, include_initialization=True, include_log_integrity=True,
        initialization_delay={'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 100})
    module.install()
    assert len(bases) == 11 and len(assets) == 28 and len(private) == 8
    engine = loaded(monkeypatch, module, tmp_path, module.ENGINE_MODULE, ENGINE, bases)
    args = types.SimpleNamespace(api_key='EXAMPLE-private-key', admin_api_key='EXAMPLE-private-admin',
                                 watermark_config='EXAMPLE-private-watermark')
    assert engine._server_args_for_logging(args) == {'served_model_name': 'EXAMPLE-model'}
    assert args.api_key == 'EXAMPLE-private-key' and engine.EXECUTIONS == 1 and module._ENGINE_PRIVACY_READY
    environment = inputs(tmp_path, version)[0]
    for name, argv in (('profiler_candidate_collection', ('seal',)),
        ('log_integrity_candidate_collection', ('seal',)), ('request_identity_candidate_collection', ('req12', 'seal')),
        ('initialization_candidate_collection', ('stages', 'seal')), ('usage_network_candidate_collection', ('obs04', 'seal'))):
        strategy = get_provider('sglang').evidence_contract(name, environment, receipt, *argv)
        required = strategy['source_profile']['groups'][strategy['source_group']]
        assert 'sglang/srt/observability/trace.py' in required and 'sglang/srt/environ.py' in required
        assert 'srt/observability/trace_async.py' in strategy['source_profile']['inventory_script']
        compile(strategy['asset_profile']['inventory_script'], 'EXAMPLE-all-assets', 'exec')
