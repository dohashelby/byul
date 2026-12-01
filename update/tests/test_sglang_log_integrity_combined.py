"""Opt-in fifth observer, with independently closed EXAMPLE sinks."""
from copy import deepcopy
import io
import json
import logging
import sys

import pytest

from guard.adapters import sglang_log_integrity_sensor as sensor
from guard.adapters.sglang_combined_preparation import candidate_session, validate_session, asset_inventory_profile
from tests.test_sglang_combined_bootstrap import fixture, loaded, HTTP_SOURCE
from tests.test_sglang_log_integrity_sensor import fixture as log_functions


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('closed', [(), ('obs09',), ('profiler', 'lif10', 'lif12', 'req12'),
    ('profiler', 'lif10', 'lif12', 'req12', 'obs09')])
def test_fifth_observer_preserves_other_sessions_and_closed_child_start(monkeypatch, tmp_path, version, closed):
    module, assets, private, receipt, bases, writers, _ = fixture(
        monkeypatch, version, closed=closed, include_log_integrity=True)
    previous = list(sys.meta_path)
    module.install()
    assert len(bases) == 5 and len(private) == 4 and len(assets) == 17
    assert sys.meta_path[1:] == previous and sys.meta_path[0] is module._FINDER
    assert module._LOG_SENSOR._BASE is bases[-1]
    module.install()
    assert len(bases) == 5
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    assert len(http.app.user_middleware) == sum(slot not in closed for slot in ('lif10', 'lif12', 'req12'))
    log = loaded(monkeypatch, module, tmp_path, sensor.LOG_MODULE, log_functions(version), bases)
    loaded(monkeypatch, module, tmp_path, sensor.REQUEST_MODULE, b'IMPORT_COUNT = 1\n', bases)
    registry = logging.Logger.manager.loggerDict
    previous_logger = registry.pop(sensor.LOGGER_NAME, None)
    stream = io.StringIO()
    try:
        monkeypatch.setattr(sys, 'stdout', stream)
        logger = log._create_logger_with_handler(sensor.LOGGER_NAME, logging.StreamHandler(stream))
        log.log_json(logger, 'request.received', {'rid': sensor.PREFIX + 'probe\r\n<script>probe</script>',
            'obj': {'text': 'EXAMPLE-private-prompt'}})
        if 'obs09' in closed:
            assert bases[-1].SESSION_SEALED and bases[-1]._OBSERVER.writer is None
            assert not hasattr(log.log_json, '__wrapped__')
        else:
            events = [(e, p) for e, p in writers['obs09'].events if e != 'MODULE']
            assert [p['phase'] for e, p in events] == ['CALL', 'CALL', 'RETURN', 'RETURN']
            assert all(p['source_verified'] for e, p in events)
            assert 'EXAMPLE-private' not in repr(events)
            assert not any(e == 'SG_LOG_JSON' for slot, writer in writers.items() if slot != 'obs09' for e, p in writer.events)
        assert stream.getvalue().count('\n') == 1
        assert receipt['runtime_qualified'] is False and receipt['whole_check_complete'] is False
    finally:
        current = registry.pop(sensor.LOGGER_NAME, None)
        if current is not None:
            for handler in current.handlers: handler.close()
        if previous_logger is not None: registry[sensor.LOGGER_NAME] = previous_logger


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_v2_receipt_checks_all_separate_keys_and_canonical_inventory(version):
    assets, private, receipt = candidate_session(version, include_log_integrity=True)
    restored = json.loads(json.dumps(receipt, sort_keys=True))
    assert restored['schema'] == 'guard-sglang-combined-candidate-session/2'
    assert validate_session(restored) == assets
    assert len(private) == 4 and len({r['sha256'] for r in receipt['private_files'].values()}) == 4
    assert set(private).isdisjoint(assets)
    for raw in private.values():
        assert json.loads(raw)['key_hex'] not in repr(restored)
    profile = asset_inventory_profile(restored)
    compile(profile['reader']['inventory_script'], 'EXAMPLE-inventory.py', 'exec')
    for kind in ('reused-session', 'changed-version', 'changed-key', 'missing-slot', 'wrong-schema'):
        bad = deepcopy(restored)
        if kind == 'reused-session':
            bad['log_integrity']['session'] = bad['profiler']['session']
        elif kind == 'changed-version': bad['log_integrity']['version'] = '0.5.21'
        elif kind == 'changed-key': bad['private_files']['log-integrity-key.json']['sha256'] = '0' * 64
        elif kind == 'missing-slot': del bad['log_integrity']
        else: bad['schema'] = 'guard-sglang-combined-candidate-session/1'
        with pytest.raises(ValueError): validate_session(bad)


def test_log_install_failure_prevents_engine_entry(monkeypatch):
    module, _, _, _, _, _, core = fixture(monkeypatch, '0.5.23', include_log_integrity=True)
    original = core._private_module
    def failed(name, filename, raw):
        result = original(name, filename, raw)
        if filename == 'guard_log_integrity_sensor.py': result.install = lambda **kwargs: False
        return result
    core._private_module = failed
    with pytest.raises(RuntimeError, match='SGLANG_COMBINED_LOG_OBSERVER_UNAVAILABLE'):
        module.install()
    assert module._INSTALLED is False
