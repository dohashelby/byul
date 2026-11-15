"""Approved 0.34 wheel source into the original stream producer and consumer; EXAMPLE only."""
import asyncio
import hashlib
import hmac
import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import vllm_baseline_stream_composition as baseline
from guard.adapters import vllm_stream_buffer_metadata as metadata
from guard.adapters import vllm_stream_buffer_sensor as stream
from guard.adapters import vllm_lifecycle_sensor as base8
from tests import test_a1_stream_buffer_sensor as original
from tests.test_lifecycle_sensor import CONTEXT


FIXTURES = Path(__file__).parent / 'fixtures/uvicorn-034'
SECRET = b'EXAMPLE-baseline-stream-private-key'


def test_exact_wheel_rows_keep_old_extension_bytes_and_distinct_abi():
    assert hashlib.sha256(Path(stream.__file__).read_bytes()).hexdigest() == baseline.EXTENSION_SHA256
    assert set(baseline.SOURCE_ROWS) == set(stream.SOURCE_ADDITIONS)
    assert baseline.SOURCE_ROWS['uvicorn.protocols.http.flow_control'] == stream.SOURCE_ADDITIONS[
        'uvicorn.protocols.http.flow_control']
    assert baseline.SOURCE_ROWS['uvicorn.protocols.http.h11_impl'] != stream.SOURCE_ADDITIONS[
        'uvicorn.protocols.http.h11_impl']
    for module, digest in baseline.SOURCE_ROWS.items():
        assert hashlib.sha256((FIXTURES / (module.rsplit('.', 1)[-1] + '.py')).read_bytes()).hexdigest() == digest
    assert baseline.STREAM_CODE_3128 == '9ce758b73185aedbab0f9d46ea379f12af3f189d3e9fc9460cab57bc9ef12c50'
    assert 'cpython-3.12.8' not in stream.RUNTIME_CODE_CONTRACTS  # original /12 policy stays fixed


def test_header_uses_private_hmac_only_for_exact_registered_stream_requests():
    raw = b'byul-lif04-' + b'a' * 32 + b'-slow'
    scope = {'type': 'http', 'path': '/v1/completions', 'headers': [(b'x-request-id', raw)]}
    digest = baseline._stream_header(scope, SECRET)
    assert digest == hmac.new(SECRET, b'guard-native-request-binding/1\0asgi-header\0' + raw,
                               hashlib.sha256).hexdigest()
    assert digest != hashlib.sha256(raw).hexdigest()
    assert baseline._stream_header({**scope, 'headers': scope['headers'] * 2}, SECRET) is None
    assert baseline._stream_header({**scope, 'path': '/start_profile'}, SECRET) is None
    assert baseline._stream_header({**scope, 'headers': []}, SECRET) is None


def test_composition_requires_key_before_extension_and_checks_original_code_contract():
    source = Path(baseline.__file__).read_bytes()
    spec = {'profile': baseline.BASE_PROFILE, 'schema': 'guard-native-lifecycle-events/28',
        'request_key_sha256': 'a' * 64, 'commit': '5204ff5c3feeb96e8a6eea65dfcb78395f90d4d8'}
    def composition(reader):
        namespace = {'__file__': str(baseline.__file__), 'SPEC': spec,
            '_configure': lambda value: value, '_binding_key': reader}
        exec(compile(source, str(baseline.__file__), 'exec', dont_inherit=True, optimize=0), namespace)
        return namespace
    denied = composition(lambda spec: (_ for _ in ()).throw(ValueError('invalid private key')))
    denied['_stream_dependency'] = lambda: (_ for _ in ()).throw(AssertionError('read before key'))
    fresh = lambda: SimpleNamespace(SOURCE_SHA={}, Observer=type('Observer', (), {}), code_digest=base8.code_digest)
    with pytest.raises(ValueError, match='invalid private key'):
        denied['_configure'](fresh())
    allowed = composition(lambda spec: ('a' * 32, SECRET))
    allowed['_stream_dependency'] = lambda: Path(stream.__file__).read_bytes()
    composed = allowed['_configure'](fresh())
    assert composed.PROFILE == baseline.PROFILE and composed.SCHEMA == baseline.SCHEMA
    assert composed.SOURCE_SHA == baseline.SOURCE_ROWS
    scope = {'type': 'http', 'path': '/v1/completions', 'headers': [
        (b'x-request-id', b'byul-lif04-' + b'a' * 32 + b'-normal')]}
    digest = composed.Observer.stream_wrap.__globals__['request_hash'](scope)
    assert digest == baseline._stream_header(scope, SECRET)
    assert digest != hashlib.sha256(scope['headers'][0][1]).hexdigest()


def test_exact_h11_producer_reaches_original_stream_projection_without_raw_id(monkeypatch):
    monkeypatch.setattr(original, 'REFERENCES', FIXTURES)
    monkeypatch.setattr(stream, 'SOURCE_ADDITIONS', dict(baseline.SOURCE_ROWS))
    monkeypatch.setattr(stream, 'RUNTIME_CODE_CONTRACTS', {
        **stream.RUNTIME_CODE_CONTRACTS, 'cpython-3.12.8': baseline.STREAM_CODE_3128})
    monkeypatch.setattr(stream, 'request_hash', lambda scope: baseline._stream_header(scope, SECRET))
    world = original.make_observer()
    raw = 'byul-lif04-' + 'a' * 32 + '-slow'
    rows = asyncio.run(original.invoke(world, raw))
    samples = [row['payload'] for row in rows if row['event'] == 'STREAM_BUFFER']
    assert {'REQUEST_ENTER', 'SEND_ENTER', 'SEND_RETURN', 'DRAIN_ENTER', 'DRAIN_RETURN',
            'RUN_RETURN', 'CONNECTION_LOST_RETURN'} <= {row['phase'] for row in samples}
    digest = baseline._stream_header({'type': 'http', 'path': '/v1/completions',
        'headers': [(b'x-request-id', raw.encode())]}, SECRET)
    assert all(metadata.validate_sample(row, sources=baseline.SOURCE_ROWS) is None for row in samples)
    assert all(digest in row['associated_requests'] for row in samples)
    assert all(row['request_sha256'] in (digest, None) for row in samples)
    assert hashlib.sha256(raw.encode()).hexdigest() not in json.dumps(samples)
    records = [{'event': 'START', 'payload': {'context': CONTEXT}, 'seq': 0, 'monotonic_ns': 0}]
    records.extend({**row, 'seq': number + 1} for number, row in enumerate(rows))
    packet = {'recordings': [{'capture': {'records': records, 'process_context_verified': True,
        'image_digest_verified': False}, 'session_owner_match': True, 'listed_file_identity_match': True}]}
    trials = [{'case_id': 'lif04-slow', 'attempted': True, 'request_id_sha256': digest}]
    limits = {'buffer_release_deadline_ms': 100, 'buffer_max_write_bytes': 1000,
        'buffer_max_process_rss_bytes': 10**10, 'buffer_max_send_wait_ms': 1000}
    projected = metadata.project(packet, trials, limits)
    assert projected['samples'] and projected['cases'][0]['unique_connection_observed'] is True
    assert projected['cases'][0]['producer_authenticated'] is False
    assert projected['cases'][0]['release_verified'] is False
    assert projected['cases'][0]['sampled_write_buffer_peak_bytes'] is None  # EXAMPLE transport


def test_exact_httptools_send_and_close_produce_keyed_rows(monkeypatch):
    monkeypatch.setattr(original, 'REFERENCES', FIXTURES)
    monkeypatch.setattr(stream, 'SOURCE_ADDITIONS', dict(baseline.SOURCE_ROWS))
    monkeypatch.setattr(stream, 'RUNTIME_CODE_CONTRACTS', {
        **stream.RUNTIME_CODE_CONTRACTS, 'cpython-3.12.8': baseline.STREAM_CODE_3128})
    monkeypatch.setattr(stream, 'request_hash', lambda scope: baseline._stream_header(scope, SECRET))
    world = original.make_observer()
    module = world.modules['uvicorn.protocols.http.httptools_impl']
    module.STATUS_LINE = {200: b'HTTP/1.1 200 OK\r\n'}
    transport = original.Transport()
    flow = world.modules['uvicorn.protocols.http.flow_control'].FlowControl(transport)
    raw = b'byul-lif04-' + b'b' * 32 + b'-normal'
    scope = {'type': 'http', 'path': '/v1/completions', 'method': 'POST',
        'headers': [(b'x-request-id', raw)], 'http_version': '1.1'}
    cycle = module.RequestResponseCycle(scope, transport, flow, logging.getLogger('owned-example'),
        logging.getLogger('owned-example'), False, [], asyncio.Event(), False, True, lambda: None)
    async def app(scope, receive, send):
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'EXAMPLE-body', 'more_body': False})
    async def run():
        await cycle.run_asgi(app)
        protocol = object.__new__(module.HttpToolsProtocol)
        protocol.__dict__.update(connections=set(), logger=logging.getLogger('owned-example'),
            cycle=cycle, flow=flow, transport=transport, timeout_keep_alive_task=None,
            client=('127.0.0.1', 1))
        protocol.connection_lost(None)
    asyncio.run(run())
    samples = [row['payload'] for row in world.observer.recorded if row['event'] == 'STREAM_BUFFER'
        and row['source_module'] == 'uvicorn.protocols.http.httptools_impl']
    assert {'SEND_ENTER', 'SEND_RETURN', 'RUN_RETURN', 'CONNECTION_LOST_RETURN'} <= {
        row['phase'] for row in samples}
    digest = baseline._stream_header(scope, SECRET)
    assert all(metadata.validate_sample(row, sources=baseline.SOURCE_ROWS) is None for row in samples)
    assert all(row['request_sha256'] in (digest, None) and digest in row['associated_requests'] for row in samples)
    assert hashlib.sha256(raw).hexdigest() not in json.dumps(samples)


def test_changed_wheel_source_is_not_installed_or_projected(monkeypatch, tmp_path):
    monkeypatch.setattr(original, 'REFERENCES', FIXTURES)
    monkeypatch.setattr(stream, 'SOURCE_ADDITIONS', dict(baseline.SOURCE_ROWS))
    monkeypatch.setattr(stream, 'RUNTIME_CODE_CONTRACTS', {
        **stream.RUNTIME_CODE_CONTRACTS, 'cpython-3.12.8': baseline.STREAM_CODE_3128})
    world = original.make_observer()
    module = original.module_from_reference('uvicorn.protocols.http.h11_impl')
    original_run = module.RequestResponseCycle.run_asgi
    changed = tmp_path / 'h11_impl.py'
    changed.write_bytes((FIXTURES / 'h11_impl.py').read_bytes() + b'\n# altered\n')
    module.__file__ = str(changed)
    with pytest.raises(ValueError):
        world.observer.instrument(module)
    assert module.RequestResponseCycle.run_asgi is original_run
