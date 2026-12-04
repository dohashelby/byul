"""Production native receipt persistence shape; EXAMPLE memory data only."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.models import canonical_json, sha256_hex, utcnow
from tests.test_sglang_reuse_c_runtime_originals import originals, journal
from tools import sglang_reuse_c_native_delivery as collector


def inputs(version='0.5.23'):
    from serving_runtime.observation import native_receipts as runtime
    start, final, expected, _ = originals()
    selected = runtime.select_request([start, final], final['request_id'])
    target = sha256_hex(('EXAMPLE-target-'+version).encode())
    source_session = '3'*32
    stamp = utcnow().isoformat()
    proof = {'schema': 'byul-runtime-termination/1', 'request': selected,
        'native_projection': {'anchor': {}, 'binding_observed': True, 'whole_scope_complete': False},
        'runtime_native_binding': {'state': 'bound'}, 'native_termination_verified': False,
        'worker_gpu_release_verified': False, 'source_data_origin': 'EXAMPLE'}
    entry = {'request_id': final['request_id'], 'capture_state': 'closed', 'capture_observed_at': stamp,
        'projection': proof, 'projection_sha256': sha256_hex(runtime.canonical(proof)),
        'source_capture': {'sha256': 'd'*64, 'bytes': 1, 'target_sha256': target, 'session': source_session},
        'selected_external_request_sha256': expected['request_sha256'], 'session_sealed': True}
    entry['entry_sha256'] = sha256_hex(runtime.canonical(entry))
    source = {'schema': runtime.SCHEMA, 'producer_source_sha256': 'c'*64, 'state': 'ok',
        'producer_authenticated': False, 'source_data_origin': 'EXAMPLE', 'capture_state': 'closed',
        'capture_observed_at': stamp, 'generated_at': stamp, 'source_event_times': [], 'entries': [entry]}
    class MemoryStore:
        rows = None
        def __init__(self): self.rows = []
        def append(self, row): self.rows.append(deepcopy(row))
    memory = MemoryStore()
    feed = runtime.NativeReceiptFeed('unused-no-read', reader_gid=10010,
                                    producer_source_sha256='c'*64, receipt_store=memory)
    feed._validate_document(source)
    # Real producer method creates the journal envelope, with no disk/store engine.
    feed._persist_entry(source, entry)
    assert len(memory.rows) == 1
    receiver = memory.rows[0]
    raw = {'feed': runtime.canonical(source), 'gateway': journal(start, final),
           'receipt': (json.dumps(receiver, ensure_ascii=False)+'\n').encode()}
    kwargs = {'gateway_path': 'gateway', 'gateway_sha256': sha256_hex(raw['gateway']),
        'feed_path': 'feed', 'feed_sha256': sha256_hex(raw['feed']),
        'receipt_path': 'receipt', 'receipt_sha256': sha256_hex(raw['receipt']), 'expected': expected,
        'producer_sha256': 'c'*64, 'target_sha256': target, 'source_session': source_session,
        'reader_gid': 10010, 'gateway_owner_uid': 2000, 'receipt_owner_uid': 2000}
    return runtime, kwargs, raw, source, receiver


def install_reader(monkeypatch, runtime, raw):
    calls = []
    def protected(path, reader_gid, **kwargs):
        calls.append((path, reader_gid, kwargs))
        return raw[path]
    monkeypatch.setattr(runtime, 'read_protected', protected)
    return calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_real_persistence_envelope_matches_sender_copy_and_exact_gateway_context(monkeypatch, version):
    runtime, kwargs, raw, source, receiver = inputs(version)
    calls = install_reader(monkeypatch, runtime, raw)
    result = collector.collect(**kwargs)
    assert result['delivery']['same_native_entry_in_sender_and_receiver']
    assert result['delivery']['source_reported_data_origin'] == 'EXAMPLE'
    assert result['delivery']['received_at_copied_from_source_generated_at']
    assert not result['delivery']['independent_arrival_time_verified']
    assert not result['delivery']['producer_authenticated'] and not result['delivery']['handler_execution_verified']
    assert not result['whole_scope_complete'] and 'EXAMPLE-PRIVATE' not in json.dumps(result)
    assert calls == [('feed',10010,{}), ('gateway',10010,{'owner_uid':2000}), ('receipt',10010,{'owner_uid':2000})]


@pytest.mark.parametrize('condition', ['receipt-clock', 'duplicated-copy', 'wrong-target', 'changed-entry'])
def test_incompatible_originals_do_not_produce_a_delivery_match(monkeypatch, condition):
    runtime, kwargs, raw, source, receiver = inputs()
    if condition == 'receipt-clock': receiver['received_at'] = '2026-01-01T00:00:00Z'
    elif condition == 'duplicated-copy': raw['receipt'] += raw['receipt']
    elif condition == 'wrong-target': kwargs['target_sha256'] = 'e'*64
    elif condition == 'changed-entry': receiver['native_feed_document']['entries'][0]['projection']['worker_gpu_release_verified'] = True
    if condition in {'receipt-clock','changed-entry'}:
        raw['receipt'] = (json.dumps(receiver)+'\n').encode()
    kwargs['receipt_sha256'] = sha256_hex(raw['receipt'])
    install_reader(monkeypatch, runtime, raw)
    with pytest.raises(ValueError): collector.collect(**kwargs)


def test_runtime_protection_failure_is_not_retried_with_a_permissive_reader(monkeypatch):
    runtime, kwargs, raw, _, _ = inputs()
    calls = []
    def denied(*args, **kw):
        calls.append(args)
        raise PermissionError('EXAMPLE-protected-file')
    monkeypatch.setattr(runtime, 'read_protected', denied)
    with pytest.raises(PermissionError): collector.collect(**kwargs)
    assert len(calls) == 1


def test_offline_cli_uses_exact_inputs_and_preserves_existing_outputs(tmp_path, monkeypatch):
    runtime, kwargs, raw, _, _ = inputs()
    install_reader(monkeypatch, runtime, raw)
    declaration, output = tmp_path/'inputs.json', tmp_path/'report.json'
    declaration.write_bytes(canonical_json(kwargs))
    argv = ['--inputs', str(declaration), '--inputs-sha256', sha256_hex(declaration.read_bytes()), '--out', str(output)]
    collector.main(argv)
    saved = json.loads(output.read_bytes())
    assert saved['delivery']['same_native_entry_in_sender_and_receiver']
    assert not saved['delivery']['independent_arrival_time_verified']
    with pytest.raises(FileExistsError): collector.main(argv)
