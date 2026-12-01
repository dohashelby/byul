"""Same-boot source hooks and immutable privacy guard, EXAMPLE sinks only."""
import asyncio
from copy import deepcopy
import importlib.machinery
import json
import sys
import types

import pytest

from guard.adapters.sglang_combined_preparation import candidate_session, validate_session, asset_inventory_profile
from tests.test_sglang_combined_bootstrap import fixture, loaded, IO, TM, IO_SOURCE, TM_SOURCE, HTTP_SOURCE
from tests.test_sglang_initialization_sensor import MODEL, MODEL_MODULE, SCHEDULER

ENGINE = b'''EXECUTIONS = 1
def _server_args_for_logging(args):
    return {'api_key': args.api_key, 'admin_api_key': args.admin_api_key, 'watermark_config': args.watermark_config,
            'served_model_name': 'EXAMPLE-model'}
def _wait_for_scheduler_ready(readers, processes): return readers
'''


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('logging', [False, True])
@pytest.mark.parametrize('closed', [(), ('init',), ('lif07',), ('init', 'lif07'),
    ('profiler', 'lif10', 'lif12', 'req12', 'obs09', 'init', 'lif07')])
def test_initialization_and_admission_sessions_stay_separate_and_privacy_survives(monkeypatch, tmp_path, version, logging, closed):
    module, assets, private, receipt, bases, writers, _ = fixture(monkeypatch, version, closed=closed,
        include_log_integrity=logging, include_initialization=True)
    module.install()
    assert len(bases) == 6 + int(logging) and len(private) == 4 + int(logging)
    assert len(assets) == 18 + 2 * int(logging) and module._INIT_SENSOR is not None
    model = loaded(monkeypatch, module, tmp_path, MODEL_MODULE, MODEL, bases)
    scheduler = loaded(monkeypatch, module, tmp_path, module._INIT_SENSOR.SCHEDULER, SCHEDULER, bases)
    scheduler.ModelRunner, scheduler.PRIVATE = model.ModelRunner, object()
    engine = loaded(monkeypatch, module, tmp_path, module.ENGINE_MODULE, ENGINE, bases)
    args = types.SimpleNamespace(api_key='EXAMPLE-private-api', admin_api_key='EXAMPLE-private-admin',
                                 watermark_config='EXAMPLE-private-watermark')
    assert engine.EXECUTIONS == 1 and module._ENGINE_PRIVACY_READY
    assert engine._server_args_for_logging(args) == {'served_model_name': 'EXAMPLE-model'}
    assert args.api_key == 'EXAMPLE-private-api' and args.admin_api_key == 'EXAMPLE-private-admin'
    owner, info = scheduler.run_scheduler_process(None, None, 0, 0, 0, None)
    assert owner.model_worker is owner.tp_worker and engine._wait_for_scheduler_ready([info], [])[0] is info
    io = loaded(monkeypatch, module, tmp_path, IO, IO_SOURCE, bases)
    token_source = TM_SOURCE.replace(b'    def _init_req_state', b'    def is_ready(self): return True\n    def _init_req_state')
    tm = loaded(monkeypatch, module, tmp_path, TM, token_source, bases)
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    assert len(http.app.user_middleware) == sum(slot not in closed for slot in ('lif10', 'lif12', 'req12', 'lif07'))
    manager = tm.TokenizerManager()
    assert manager.is_ready() is True
    async def native(scope, receive, send):
        obj = io.GenerateReqInput()
        obj.rid = 'EXAMPLE-private-native'
        return manager._init_req_state(obj, types.SimpleNamespace(scope=scope))
    async def unused(*args): pytest.fail('unexpected ASGI callback')
    chain = native
    for entry in reversed(http.app.user_middleware): chain = entry.cls(chain)
    scope = {'type': 'http', 'method': 'POST', 'path': '/v1/completions',
             'headers': [(b'x-request-id', b'byul-lif07-EXAMPLE') ]}
    assert asyncio.run(chain(scope, unused, unused)) is not None
    if 'init' not in closed:
        events = writers['init'].events
        assert any(e == 'SG_INIT_PROCESS' for e, p in events)
        assert any(e == 'SG_INIT_CALL' and p['point'] == 'ModelRunner.load_model' for e, p in events)
    else:
        assert module._INIT_SENSOR._BASE.SESSION_SEALED and module._INIT_SENSOR._BASE._OBSERVER.writer is None
    if 'lif07' not in closed:
        assert len([p for e, p in writers['lif07'].events if e == 'SG_ASSIGNMENT' and p['phase'] == 'RETURN']) == 1
    for slot in ('lif10', 'lif12', 'req12'):
        if slot in writers: assert not any(e == 'SG_ASSIGNMENT' for e, p in writers[slot].events)
    assert 'EXAMPLE-private' not in repr([w.events for w in writers.values()])
    assert receipt['initialization']['worker_delay_integrated'] is False
    assert receipt['whole_check_complete'] is False


@pytest.mark.parametrize('damage', ['source', 'cached-code', 'privacy'])
def test_engine_source_cache_and_privacy_failure_stop_owned_import(monkeypatch, tmp_path, damage):
    module, _, _, _, bases, _, _ = fixture(monkeypatch, '0.5.23', include_initialization=True)
    module.install()
    if damage == 'cached-code':
        monkeypatch.setattr(importlib.machinery.SourceFileLoader, 'get_code', lambda self, name:
            compile(ENGINE + b'\nUNTRUSTED_CODE_EXECUTED=True\n', str(tmp_path / 'engine.py'), 'exec'))
    elif damage == 'privacy':
        module._PROTECT_LOGGING_ARGS = lambda native: (_ for _ in ()).throw(RuntimeError('EXAMPLE-private-error'))
    with pytest.raises(RuntimeError, match='SGLANG_COMBINED_ENGINE_(SOURCE_UNVERIFIED|PRIVACY_UNAVAILABLE)'):
        loaded(monkeypatch, module, tmp_path, module.ENGINE_MODULE, ENGINE, bases, mismatch=damage == 'source')
    native = sys.modules[module.ENGINE_MODULE]
    assert not hasattr(native, 'UNTRUSTED_CODE_EXECUTED')
    if damage != 'privacy': assert not hasattr(native, 'EXECUTIONS')
    assert module._ENGINE_PRIVACY_READY is False


@pytest.mark.parametrize('logging', [False, True])
def test_v3_receipt_binds_all_sessions_keys_and_current_asset_bytes(logging):
    assets, private, receipt = candidate_session('0.5.23', include_initialization=True, include_log_integrity=logging)
    assert receipt['schema'] == 'guard-sglang-combined-candidate-session/3'
    assert validate_session(json.loads(json.dumps(receipt, sort_keys=True))) == assets
    assert len(private) == 4 + int(logging) and len({r['sha256'] for r in receipt['private_files'].values()}) == len(private)
    compile(asset_inventory_profile(receipt)['reader']['inventory_script'], 'EXAMPLE-inventory.py', 'exec')
    for change in ('missing-init', 'wrong-schema', 'key', 'session', 'admission'):
        bad = deepcopy(receipt)
        if change == 'missing-init': del bad['initialization']
        elif change == 'wrong-schema': bad['schema'] = 'guard-sglang-combined-candidate-session/2'
        elif change == 'key': bad['private_files']['request-identity-lif07-key.json']['sha256'] = '0' * 64
        elif change == 'session': bad['initialization']['session'] = bad['profiler']['session']
        else: bad['initialization']['admission']['slot'] = 'lif10'
        with pytest.raises(ValueError): validate_session(bad)
