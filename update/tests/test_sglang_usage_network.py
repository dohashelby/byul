"""EXAMPLE native wrappers/audit metadata; never import SGLang or connect a socket."""
import ast
from copy import deepcopy
import hashlib
import importlib.machinery
import json
import os
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_usage_network_sensor as sensor
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_usage_network_preparation import candidate_session, validate_session
from guard.adapters.sglang_usage_network_recording import parse_recording
from guard.adapters.sglang_usage_network_sources import source_profile
from guard.adapters.sglang_initialization_recording import canonical

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = 'EXAMPLE-private-never-persist'
NATIVE = b'''opentelemetry_imported = True
opentelemetry_initialized = False
tracer = None
def process_tracing_init(otlp_endpoint, server_name, trace_modules=None):
    global opentelemetry_initialized, tracer
    if otlp_endpoint == 'RAISE': raise PRIVATE_ERROR
    opentelemetry_initialized, tracer = True, RESULT
    return RESULT
def get_otlp_span_exporter(endpoint): return RESULT
def fastapi_telemetry_disabled_kwargs(): return {'telemetry': {'tracing': False, 'metrics': False, 'logs': False}}
class TraceReqContext:
    def __init__(self): self.tracing_enable = True
    def trace_set_root_attrs(self, attrs): self.received = attrs; return RESULT
    def trace_set_thread_attrs(self, attrs): self.received = attrs; return RESULT
    @property
    def private(self): raise AssertionError('observer invoked a property')
'''


def fixture(tmp_path, monkeypatch, version='0.5.23', slot='obs04', *, mismatch=False, bundle=None):
    assets, private, prepared = candidate_session(version, slot=slot) if bundle is None else bundle
    base = types.ModuleType('_EXAMPLE_usage_network_base8')
    source = ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py'
    base.__file__ = str(source)
    exec(compile(source.read_bytes(), str(source), 'exec', dont_inherit=True, optimize=0), vars(base))
    def dependency(path, expected):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected
        return raw
    monkeypatch.setattr(helper, '_dependency', dependency)
    sensor.configure(base, source_profile(version), private[next(iter(private))], slot, helper)
    observer = base.Observer({'session': prepared['session']}, 'a' * 64)
    context = {'pid': os.getpid(), 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e' * 64,
               'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f' * 64}
    class Writer:
        closed, fd = False, None
        def __init__(self): self.context, self.events = context, []
        def write(self, event, payload):
            if not self.closed: self.events.append((event, deepcopy(payload)))
    observer.writer = writer = Writer()
    base._OBSERVER = observer
    path = tmp_path / 'trace.py'
    path.write_bytes(NATIVE)
    base.SOURCE_SHA[sensor.TRACE] = '0' * 64 if mismatch else hashlib.sha256(NATIVE).hexdigest()
    native = types.ModuleType(sensor.TRACE)
    native.RESULT, native.PRIVATE_ERROR = object(), RuntimeError(PRIVATE)
    monkeypatch.setitem(sys.modules, sensor.TRACE, native)
    loader = importlib.machinery.SourceFileLoader(sensor.TRACE, str(path))
    base.CheckedLoader(sensor.TRACE, loader, observer).exec_module(native)
    original_stat = sensor.os.stat
    def stat(path, *args, **kwargs):
        if str(path) == '/proc/self/ns/net': return types.SimpleNamespace(st_ino=5678)
        return original_stat(path, *args, **kwargs)
    monkeypatch.setattr(sensor.os, 'stat', stat)
    for name, result in (('geteuid', 1000), ('getegid', 1000), ('getgroups', [1000, 1001])):
        monkeypatch.setattr(sensor.os, name, lambda value=result: value, raising=False)
    monkeypatch.setattr(sensor.sys, 'audit', lambda event, *args: observer.audit_callback(event, args))
    return assets, private, prepared, base, observer, writer, native


def recording(prepared, events, context):
    settings, filename = sensor.session_paths(prepared['slot'])
    profile = source_profile(prepared['version'])
    start = {'schema': sensor.SCHEMA, 'profile': sensor.PROFILE, 'commit': profile['source_commit'],
        'session': prepared['session'], 'settings_sha256': prepared['assets'][settings.rsplit('/', 1)[-1]]['sha256'],
        'sensor_sha256': prepared['assets']['guard_usage_network_sensor.py']['sha256'],
        'context': context, 'producer_authenticated': False, 'slot': prepared['slot'],
        'key_sha256': prepared['private_files'][filename]['sha256'], 'catalog_sha256': sensor.CATALOG_SHA256}
    values = [('START', start), *deepcopy(events), ('END', {'reason': 'SEALED'})]
    # These test loader bytes are synthetic; wire parsing independently checks
    # the actual fixed tag source digest, not that synthetic loader digest.
    for event, payload in values:
        if event == 'MODULE' and payload.get('verified'):
            payload['source_sha256'] = profile['sources'][sensor.TRACE.replace('.', '/') + '.py']['sha256']
    return wire(values)


def wire(values):
    previous, rows = '0' * 64, []
    for seq, (event, payload) in enumerate(values):
        line = canonical({'seq': seq, 'event': event, 'payload': payload, 'previous_sha256': previous, 'monotonic_ns': seq + 100})
        rows.append(line)
        previous = hashlib.sha256(line).hexdigest()
    return b''.join(rows)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['obs04', 'obs05', 'plt07'])
def test_native_result_private_values_and_audit_attempts_remain_distinct(tmp_path, monkeypatch, version, slot):
    assets, private, prepared, _, observer, writer, native = fixture(tmp_path, monkeypatch, version, slot)
    assert validate_session(json.loads(json.dumps(prepared))) == assets
    assert len(assets) == 6 and len(private) == 1 and prepared['bootstrap_integrated'] is False
    assert native.process_tracing_init('http://' + PRIVATE + ':4318/v1/traces', PRIVATE) is native.RESULT
    assert native.get_otlp_span_exporter('http://' + PRIVATE + ':4318') is native.RESULT
    assert native.fastapi_telemetry_disabled_kwargs() == {'telemetry': {'tracing': False, 'metrics': False, 'logs': False}}
    class Value:
        def __repr__(self): raise AssertionError('observer read a field value')
    values = {'known_field': Value(), PRIVATE: Value()}
    owner = native.TraceReqContext()
    assert owner.trace_set_root_attrs(values) is native.RESULT and owner.received is values
    class Socket:
        @property
        def family(self): raise AssertionError('observer read a socket property')
    observer.audit_callback('socket.connect', (Socket(), (PRIVATE, 4318)))
    observer.audit_callback('socket.sendto', (Socket(), '/private/' + PRIVATE))
    raw = recording(prepared, writer.events, writer.context)
    rows, summary = parse_recording(raw, prepared)
    assert len(summary['trace_calls']) == 4 and len(summary['network_attempts']) == 2
    assert not summary['gaps'] and summary['network_contexts'][0]['callback_self_tested'] is True
    assert summary['all_network_traffic_observed'] is summary['socket_operation_success_verified'] is False
    assert summary['actual_report_payload_fields_verified'] is summary['usage_feature_absence_proven'] is False
    assert summary['physical_process_binding_verified'] is summary['runtime_qualified'] is summary['whole_check_complete'] is False
    assert PRIVATE.encode() not in raw and PRIVATE not in repr(summary)
    assert all(not row['send_or_receipt_verified'] for row in summary['trace_calls'])


@pytest.mark.parametrize('error_type', [RuntimeError, KeyboardInterrupt])
def test_native_exception_is_preserved_without_message_collection(tmp_path, monkeypatch, error_type):
    _, _, _, _, _, writer, native = fixture(tmp_path, monkeypatch)
    error = error_type(PRIVATE)
    native.PRIVATE_ERROR = error
    with pytest.raises(error_type) as caught: native.process_tracing_init('RAISE', PRIVATE)
    assert caught.value is error
    phases = [p['phase'] for event, p in writer.events if event == 'SG_USAGE_CALL']
    assert phases == ['CALL', 'RAISE'] and PRIVATE not in repr(writer.events)


def test_source_mismatch_preserves_native_calls_and_records_no_claimed_hook(tmp_path, monkeypatch):
    _, _, prepared, _, observer, writer, native = fixture(tmp_path, monkeypatch, mismatch=True)
    assert native.process_tracing_init(PRIVATE, PRIVATE) is native.RESULT
    assert not any(event == 'SG_USAGE_CALL' for event, _ in writer.events)
    assert writer.events == [('MODULE', {'module': sensor.TRACE, 'verified': False})]
    observer.audit_callback('socket.connect', (None, ('127.0.0.1', 4318)))
    summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)[1]
    assert 'trace_source_unverified' in summary['gaps'] and summary['whole_check_complete'] is False


def test_audit_hook_does_not_enforce_network_policy_or_claim_no_traffic(tmp_path, monkeypatch):
    _, _, prepared, _, observer, writer, _ = fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(sensor.sys, 'audit', lambda *args: None)
    observer.audit_callback('socket.connect', (None, (PRIVATE, 4318)))
    assert not any(event.startswith('SG_NETWORK') for event, _ in writer.events)
    summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)[1]
    assert 'python_socket_audit_selftest_unobserved' in summary['gaps']
    assert summary['all_network_traffic_observed'] is False


@pytest.mark.parametrize('event,address', [('socket.connect', ('127.0.0.1', True)), ('socket.sendto', object()),
    ('socket.sendmsg', None), ('socket.connect', ('::1', 4318, 0, 1))])
def test_unknown_destination_is_not_replaced_with_an_allowlisted_sink(tmp_path, monkeypatch, event, address):
    _, _, prepared, _, observer, writer, _ = fixture(tmp_path, monkeypatch)
    observer.audit_callback(event, (None, address))
    summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)[1]
    assert len(summary['network_attempts']) == 1
    assert summary['network_attempts'][0]['connection_succeeded_verified'] is False
    if address is None or type(address) is object or type(address) is tuple and type(address[1]) is bool:
        assert 'network_endpoint_unobserved' in summary['gaps']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_fixed_tag_functions_match_catalog_without_importing_engine(version):
    profile = source_profile(version)
    raw = (ROOT / 'tests/fixtures' / ('sglang-' + version) / 'trace.py').read_bytes()
    expected = profile['sources']['sglang/srt/observability/trace.py']
    assert len(raw) == expected['size'] and hashlib.sha256(raw).hexdigest() == expected['sha256']
    tree = ast.parse(raw)
    functions = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    assert set(sensor.FUNCTIONS[sensor.TRACE]) <= functions
    compile(profile['inventory_script'], 'EXAMPLE-usage-source-reader', 'exec')
    text = profile['inventory_script']
    assert 'srt/observability/trace.py' in text and 'opentelemetry-sdk' in text
    assert profile['source_status'] == 'TAG_SOURCE_CANDIDATE'


@pytest.mark.parametrize('damage', ['session', 'key', 'source', 'raw-field', 'claimed-payload', 'claimed-send',
    'claimed-connect', 'no-audit', 'same-operation', 'raw-host', 'bad-point', 'bool-uid', 'bad-python', 'extra-after-end'])
def test_closed_wire_rejects_foreign_context_raw_data_or_fabricated_delivery(tmp_path, monkeypatch, damage):
    _, _, prepared, _, observer, writer, native = fixture(tmp_path, monkeypatch)
    native.fastapi_telemetry_disabled_kwargs()
    observer.audit_callback('socket.connect', (None, ('127.0.0.1', 4318)))
    values = [(row['event'], row['payload']) for row in map(json.loads, recording(prepared, writer.events, writer.context).splitlines())]
    start = values[0][1]
    call = next(p for e, p in values if e == 'SG_USAGE_CALL')
    net = next(p for e, p in values if e == 'SG_NETWORK_ATTEMPT')
    audit = next(p for e, p in values if e == 'SG_NETWORK_CONTEXT')
    if damage == 'session': start['session'] = '0' * 32
    elif damage == 'key': start['key_sha256'] = '0' * 64
    elif damage == 'source': next(p for e, p in values if e == 'MODULE')['source_sha256'] = '0' * 64
    elif damage == 'raw-field': call['field_hmac_sha256'] = [PRIVATE]
    elif damage == 'claimed-payload': call['payload_fields_verified'] = True
    elif damage == 'claimed-send': call['send_or_receipt_verified'] = True
    elif damage == 'claimed-connect': net['connection_succeeded_verified'] = True
    elif damage == 'no-audit': values = [(e, p) for e, p in values if e != 'SG_NETWORK_CONTEXT']
    elif damage == 'same-operation': net['operation'] = call['operation']
    elif damage == 'raw-host': net['endpoint']['host'] = PRIVATE
    elif damage == 'bad-point': call['point'] = 'arbitrary_function'
    elif damage == 'bool-uid': audit['uid'] = True
    elif damage == 'bad-python': audit['python'] = [0, 0, 0]
    else: values.append(('SG_NETWORK_ATTEMPT', deepcopy(net)))
    with pytest.raises(ValueError): parse_recording(wire(values), prepared)
