"""EXAMPLE contracts using reviewed function AST; never import an engine."""
import ast
from copy import deepcopy
import hashlib
import importlib.machinery
import io
import json
import logging
from pathlib import Path
import sys
import types
from unittest.mock import patch

import pytest

from guard.adapters import sglang_log_integrity_sensor as sensor
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_log_integrity_preparation import candidate_session, validate_session
from guard.adapters.sglang_serving_sources import source_profile

ROOT = Path(__file__).resolve().parents[1]
SESSION, KEY = 'a' * 32, b'\x12' * 32
PRIVATE = json.dumps({'schema': 'guard-lifecycle-request-key/1', 'session': SESSION,
                      'key_hex': KEY.hex()}).encode()


def fixture(version):
    raw = (ROOT / 'tests/fixtures' / ('sglang-' + version) / 'log_utils.py').read_bytes()
    expected = source_profile(version)['sources'][sensor.LOG_MODULE.replace('.', '/') + '.py']
    assert len(raw) == expected['size'] and hashlib.sha256(raw).hexdigest() == expected['sha256']
    selected = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef)
                and node.name in sensor.FUNCTION_POINTS[sensor.LOG_MODULE]]
    assert len(selected) == 2
    # Execute only the two reviewed functions with stdlib dependencies. No
    # torch/SGLang package imports, fake engine installation or inference.
    return ('from __future__ import annotations\nimport json, logging\nfrom datetime import datetime\n'
            + '\n'.join(ast.unparse(node) for node in selected)).encode()


def base(version):
    path = ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py'
    result = types.ModuleType('_EXAMPLE_log_integrity_base')
    result.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True, optimize=0), vars(result))
    def dependency(path, expected):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected == sensor.BASE_SHA256
        return raw
    with patch.object(helper, '_dependency', dependency):
        sensor.configure(result, source_profile(version), PRIVATE, helper)
    observer = result.Observer({'session': SESSION}, 'b' * 64)
    events = []
    observer.emit = lambda event, payload: events.append((event, payload))
    result._OBSERVER = observer
    return result, observer, events


def load(candidate, observer, path, raw):
    path.write_bytes(raw)
    module = types.ModuleType(sensor.LOG_MODULE)
    loader = importlib.machinery.SourceFileLoader(sensor.LOG_MODULE, str(path))
    candidate.CheckedLoader(sensor.LOG_MODULE, loader, observer).exec_module(module)
    return module


@pytest.fixture(autouse=True)
def isolated_logger():
    # Test-only logger registry isolation, restored after every case.
    registry = logging.Logger.manager.loggerDict
    previous = registry.pop(sensor.LOGGER_NAME, None)
    yield
    current = registry.pop(sensor.LOGGER_NAME, None)
    if type(current) is logging.Logger:
        for handler in current.handlers:
            handler.close()
    if previous is not None:
        registry[sensor.LOGGER_NAME] = previous


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_reviewed_function_ast_is_identical_between_versions(version):
    assert fixture(version) == fixture('0.5.22')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('suffix', ['normal', 'lf\nlevel=ERROR', 'cr\rprocess=forged',
    'crlf\r\nsource=forged', '|principal=probe|status=probe|level=ERROR',
    '<script>probe</script><tr data-event-index="fake">probe</tr>'])
def test_native_emit_metadata_and_only_rid_fingerprint_are_observed(tmp_path, version, suffix):
    candidate, observer, events = base(version)
    raw = fixture(version)
    candidate.SOURCE_SHA[sensor.LOG_MODULE] = hashlib.sha256(raw).hexdigest()
    module = load(candidate, observer, tmp_path / 'log_utils.py', raw)
    observer.modules[sensor.REQUEST_MODULE] = {'source_sha256': candidate.SOURCE_SHA[sensor.REQUEST_MODULE]}
    stream = io.StringIO()
    rid = sensor.PREFIX + suffix
    with patch.object(sys, 'stdout', stream):
        handler = logging.StreamHandler(sys.stdout)
        logger = module._create_logger_with_handler(sensor.LOGGER_NAME, handler)
        assert logger.handlers == [handler] and handler.stream is stream
        assert module.log_json(logger, 'request.received', {
            'rid': rid, 'obj': {'text': 'EXAMPLE-private-prompt', 'output': 'EXAMPLE-private-output'}}) is None
    rows = [(e, p) for e, p in events if e != 'MODULE']
    assert [(e, p['phase']) for e, p in rows] == [
        ('SG_LOG_JSON', 'CALL'), ('SG_LOG_HANDLER', 'CALL'),
        ('SG_LOG_HANDLER', 'RETURN'), ('SG_LOG_JSON', 'RETURN')]
    assert len({p['operation'] for e, p in rows}) == 1
    assert all(p['rid_hmac_sha256'] == sensor.fingerprint(KEY, rid) for e, p in rows)
    assert all(p['source_verified'] and p['stdout_delivery_verified'] is False for e, p in rows)
    handlers = [p for e, p in rows if e == 'SG_LOG_HANDLER']
    assert all(p['level'] == 'INFO' and p['process'] > 0 and p['native_source_matched']
               and p['native_logger_matched'] for p in handlers)
    assert 'EXAMPLE-private' not in repr(events) and rid not in repr(events)
    captured = stream.getvalue()
    assert captured.count('\n') == 1 and captured.count('\r') == 0
    assert json.loads(captured.split('] ', 1)[1])['rid'] == rid
    assert sensor._CALL.get() is None


@pytest.mark.parametrize('mode', ['source-mismatch', 'code-mismatch', 'missing-point'])
def test_loader_mismatch_preserves_native_fallback_without_observation(tmp_path, mode):
    candidate, observer, events = base('0.5.23')
    raw = fixture('0.5.23')
    if mode == 'missing-point':
        raw = raw.replace(b'def log_json(', b'def other(')
    candidate.SOURCE_SHA[sensor.LOG_MODULE] = '0' * 64 if mode == 'source-mismatch' else hashlib.sha256(raw).hexdigest()
    if mode == 'code-mismatch':
        def changed_code(self, name):
            return compile(raw + b'\nEXAMPLE_CHANGED = True\n', str(tmp_path / 'log_utils.py'), 'exec')
        with patch.object(importlib.machinery.SourceFileLoader, 'get_code', changed_code):
            module = load(candidate, observer, tmp_path / 'log_utils.py', raw)
    else:
        module = load(candidate, observer, tmp_path / 'log_utils.py', raw)
    assert events == [('MODULE', {'module': sensor.LOG_MODULE, 'verified': False})]
    assert not hasattr(module._create_logger_with_handler, '__wrapped__')


@pytest.mark.parametrize('mode', ['alternate-stream', 'preexisting-handler', 'filter', 'custom-handler'])
def test_unsupported_handler_is_not_replaced_or_credited(tmp_path, mode):
    candidate, observer, events = base('0.5.23')
    raw = fixture('0.5.23')
    candidate.SOURCE_SHA[sensor.LOG_MODULE] = hashlib.sha256(raw).hexdigest()
    module = load(candidate, observer, tmp_path / 'log_utils.py', raw)
    stream = io.StringIO()
    with patch.object(sys, 'stdout', stream):
        if mode == 'custom-handler':
            class Custom(logging.StreamHandler): pass
            handler = Custom(stream)
        else:
            handler = logging.StreamHandler(io.StringIO() if mode == 'alternate-stream' else stream)
        if mode == 'filter':
            handler.addFilter(logging.Filter())
        if mode == 'preexisting-handler':
            logging.getLogger(sensor.LOGGER_NAME).addHandler(logging.StreamHandler(stream))
        result = module._create_logger_with_handler(sensor.LOGGER_NAME, handler)
        assert type(result) is logging.Logger and 'emit' not in vars(handler)
        module.log_json(result, 'request.received', {'rid': sensor.PREFIX + 'example'})
    assert not any(e == 'SG_LOG_HANDLER' for e, p in events)


def test_suppressed_stream_write_error_does_not_establish_delivery(tmp_path):
    candidate, observer, events = base('0.5.23')
    raw = fixture('0.5.23')
    candidate.SOURCE_SHA[sensor.LOG_MODULE] = hashlib.sha256(raw).hexdigest()
    module = load(candidate, observer, tmp_path / 'log_utils.py', raw)
    class Broken(io.StringIO):
        def write(self, value): raise OSError('EXAMPLE-private-stream-error')
    with patch.object(sys, 'stdout', Broken()), patch.object(logging, 'raiseExceptions', False):
        logger = module._create_logger_with_handler(sensor.LOGGER_NAME, logging.StreamHandler(sys.stdout))
        assert module.log_json(logger, 'request.received', {'rid': sensor.PREFIX + 'example'}) is None
    assert [p['phase'] for e, p in events if e == 'SG_LOG_HANDLER'] == ['CALL', 'RETURN']
    assert all(p['stdout_delivery_verified'] is False for e, p in events if e != 'MODULE')
    assert 'EXAMPLE-private' not in repr(events)


def test_native_exception_and_observer_failure_are_preserved(tmp_path):
    candidate, observer, events = base('0.5.23')
    raw = fixture('0.5.23')
    candidate.SOURCE_SHA[sensor.LOG_MODULE] = hashlib.sha256(raw).hexdigest()
    module = load(candidate, observer, tmp_path / 'log_utils.py', raw)
    error = RuntimeError('EXAMPLE-private-native-error')
    def failed(*args, **kwargs): raise error
    wrapped = observer.wrap(sensor.LOG_MODULE, 'log_utils.log_json', failed)
    with pytest.raises(RuntimeError) as caught:
        wrapped(logging.getLogger(sensor.LOGGER_NAME), 'request.received', {'rid': sensor.PREFIX + 'example'})
    assert caught.value is error and sensor._CALL.get() is None
    assert [p['phase'] for e, p in events if e == 'SG_LOG_JSON'] == ['CALL', 'RAISE']
    observer.emit = failed
    with pytest.raises(RuntimeError) as caught:
        wrapped(logging.getLogger(sensor.LOGGER_NAME), 'request.received', {'rid': sensor.PREFIX + 'example'})
    assert caught.value is error and sensor._CALL.get() is None


def test_foreign_values_and_nontrial_calls_are_not_inspected():
    _, observer, events = base('0.5.23')
    class Private:
        def __repr__(self): pytest.fail('private value inspected')
        def __str__(self): pytest.fail('private value inspected')
        def __getattribute__(self, name): pytest.fail('private value inspected')
    sentinel = object()
    def native(*args, **kwargs): return sentinel
    wrapped = observer.wrap(sensor.LOG_MODULE, 'log_utils.log_json', native)
    logger = logging.getLogger(sensor.LOGGER_NAME)
    assert wrapped(logger, 'request.received', {'rid': sensor.PREFIX + 'probe', 'obj': Private()}) is sentinel
    assert [p['phase'] for e, p in events] == ['CALL', 'RETURN']
    assert all(set(p) == {'operation', 'rid_hmac_sha256', 'source_verified', 'stdout_delivery_verified', 'phase'} for e, p in events)
    events.clear()
    for event, rid in [('request.received', 'other-private-id'), ('request.finished', sensor.PREFIX + 'probe'),
                       ('request.received', Private())]:
        assert wrapped(logger, event, {'rid': rid, 'obj': Private()}) is sentinel
    assert events == [] and sensor._CALL.get() is None


def test_failed_module_requalification_revokes_previous_source_metadata():
    _, observer, _ = base('0.5.23')
    observer.modules[sensor.LOG_MODULE] = {'source_sha256': 'a' * 64}
    parent = type(observer).__mro__[1]
    emitted = []
    with patch.object(parent, 'emit', lambda self, event, payload: emitted.append((event, payload))):
        type(observer).emit(observer, 'MODULE', {'module': sensor.LOG_MODULE, 'verified': False})
    assert sensor.LOG_MODULE not in observer.modules
    assert emitted == [('MODULE', {'module': sensor.LOG_MODULE, 'verified': False})]


@pytest.mark.parametrize('mode', ['normal', 'wrong-key', 'wrong-source', 'unknown-release'])
def test_install_checks_assets_before_opening_native_candidate_session(mode):
    assets, private, receipt = candidate_session('0.5.23')
    cloned = types.ModuleType('_EXAMPLE_checked_helper')
    cloned.__dict__.update(vars(helper))
    cloned.__file__ = '/guard-lifecycle/guard_request_identity_sensor.py'
    opened = []
    def dependency(path, expected):
        raw = assets[Path(path).name]
        assert hashlib.sha256(raw).hexdigest() == expected
        if mode == 'wrong-source' and Path(path).name == 'guard_lifecycle_base.py':
            raise ValueError('EXAMPLE_CHANGED_SOURCE')
        return raw
    cloned._dependency = dependency
    original_configure = sensor.configure
    def configured(*args):
        result = original_configure(*args)
        result.install = lambda path, **kwargs: opened.append((path, kwargs)) or True
        return result
    digest = receipt['private_files'][sensor.KEY_FILE]['sha256'] if mode != 'wrong-key' else '0' * 64
    with patch.object(sensor, '_BASE', None), patch.object(sensor, 'configure', configured), \
            patch.object(sensor, '_private_key', lambda base, helper: private[sensor.KEY_FILE]), \
            patch.object(sensor.importlib.metadata, 'version', lambda name: '0.5.21' if mode == 'unknown-release' else '0.5.23'):
        installed = sensor.install(expected_key_sha256=digest, helper=cloned)
        assert installed is (mode == 'normal')
        if installed:
            assert sensor._BASE.PROFILE == sensor.PROFILE and sensor._BASE.SESSION_SEALED is False
            assert opened == [(sensor.SETTINGS, {'open_sink': True})]
            assert sensor.install(expected_key_sha256=digest, helper=cloned) is False
        else:
            assert sensor._BASE is None and opened == []
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_prepared_assets_separate_private_key_and_reject_tampering(version):
    assets, private, receipt = candidate_session(version)
    assert validate_session(json.loads(json.dumps(receipt))) == assets
    assert set(private) == {sensor.KEY_FILE} and sensor.KEY_FILE not in assets
    key = json.loads(private[sensor.KEY_FILE])['key_hex']
    assert key not in repr(receipt) and key not in repr(assets)
    assert receipt['runtime_qualified'] is False and receipt['whole_check_complete'] is False
    other = candidate_session(version)[2]
    assert other['session'] != receipt['session'] and other['private_files'] != receipt['private_files']
    for change in ('asset', 'key', 'session', 'qualification', 'extra'):
        bad = deepcopy(receipt)
        if change == 'asset': bad['assets']['guard_log_integrity_sensor.py']['sha256'] = '0' * 64
        elif change == 'key': bad['private_files'][sensor.KEY_FILE]['bytes'] = True
        elif change == 'session': bad['session'] = '../EXAMPLE'
        elif change == 'qualification': bad['runtime_qualified'] = True
        else: bad['EXAMPLE-extra'] = True
        with pytest.raises(ValueError, match='SGLANG_LOG_INTEGRITY_SESSION_UNVERIFIED'):
            validate_session(bad)
