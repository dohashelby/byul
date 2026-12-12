"""LIF-07 pre-engine/worker window consumer over an owned EXAMPLE recording."""
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import types
from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a import sglang_reuse_a_identity_sensor as identity
from guard_sglang.native_a.sglang_reuse_a_identity_recording import canonical
from guard_sglang.native_a.sglang_reuse_a_request_window import (
    parse_window_recording, parse_window_recordings, request_window_evidence_inputs, review_request_window,
)
from guard_sglang.native_c import sglang_lif07_window_preparation as prep
from guard_sglang.native_c import sglang_lif07_window_sensor as window
from guard_sglang.native_c.sglang_serving_sources import source_profile
from guard_sglang.native_c.sglang_scheduler_flow_sources import release as scheduler_release

ENV = {'id': 'ENV-EXAMPLE', 'kind': 'ENV', 'revision': 1, 'sha256': 'a' * 64}
CONTEXT = {'pid': os.getpid(), 'start_ticks': 1, 'uid': 2000, 'boot_sha256': '1' * 64,
           'pid_namespace': 2, 'time_namespace': 3, 'time_offsets_sha256': '4' * 64}


def _modules(monkeypatch):
    io = types.ModuleType(window.IO)
    batch = types.ModuleType(window.BATCH)
    tokenizer = types.ModuleType(window.TOKENIZER)
    worker = types.ModuleType(window.WORKER)
    runner = types.ModuleType(window.RUNNER)

    class GenerateReqInput:
        pass

    class Req:
        def __init__(self, rid):
            self.rid = rid

    class ScheduleBatch:
        def __init__(self, reqs):
            self.reqs = list(reqs)

    class TokenizerManager:
        def __init__(self):
            self.rid_to_state = {}

        def _init_req_state(self, obj, request=None):
            self.rid_to_state[obj.rid] = object()
            return obj

    class ModelRunner:
        def forward(self, forward_batch=None):
            return forward_batch

    class TpModelWorker:
        tp_rank = 0
        pp_rank = 0
        dp_rank = 0
        gpu_id = 0

        def forward_batch_generation(self, batch, forward_batch=None):
            return ModelRunner().forward(forward_batch)

    io.GenerateReqInput = GenerateReqInput
    batch.Req, batch.ScheduleBatch = Req, ScheduleBatch
    tokenizer.TokenizerManager = TokenizerManager
    worker.TpModelWorker = TpModelWorker
    runner.ModelRunner = ModelRunner
    for name, module in ((window.IO, io), (window.BATCH, batch),
                         (window.TOKENIZER, tokenizer), (window.WORKER, worker),
                         (window.RUNNER, runner)):
        monkeypatch.setitem(sys.modules, name, module)
    return io, batch, tokenizer, worker, runner


def recording(version, monkeypatch):
    _, private, prepared = prep.candidate_session(version)
    key = identity.decode_key(private['request-identity-lif07-key.json'])[1]
    io, batch_module, tokenizer_module, worker_module, runner_module = _modules(monkeypatch)

    def dependency(path, expected):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected
        return raw

    monkeypatch.setattr(identity, '_dependency', dependency)
    legacy_path = immutable.__file__
    base = types.ModuleType('_EXAMPLE_LIF07_BASE')
    base.__file__ = legacy_path
    exec(compile(open(legacy_path, 'rb').read(), legacy_path, 'exec', dont_inherit=True, optimize=0), vars(base))
    release = source_profile(version)
    configured = window.configure(base, release, private['request-identity-lif07-key.json'],
                                  helper=identity, scheduler_release=scheduler_release(version),
                                  request_context=lambda: current_context[0])
    observer = configured.Observer({'session': prepared['session']}, 'a' * 64)
    events = []
    observer.emit = lambda event, payload: events.append((event, deepcopy(payload), time.monotonic_ns()))
    for module in (window.TOKENIZER, window.IO, window.WORKER, window.RUNNER, window.BATCH):
        observer.modules[module] = {}
    scope = {'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions'}
    request_hmac = identity.fingerprint(key, 'asgi-header', b'byul-lif07-example')
    invocation_hmac = identity.fingerprint(key, 'asgi-invocation', b'example-invocation')
    current_context = [{'pid': os.getpid(), 'scope_id': id(scope), 'closed': False,
                        'request': request_hmac, 'invocation': invocation_hmac}]
    manager = tokenizer_module.TokenizerManager()
    tokenizer_module.TokenizerManager._init_req_state = observer.wrap(
        window.TOKENIZER, 'TokenizerManager._init_req_state',
        tokenizer_module.TokenizerManager._init_req_state)
    worker = worker_module.TpModelWorker()
    worker_module.TpModelWorker.forward_batch_generation = observer.wrap(
        window.WORKER, 'TpModelWorker.forward_batch_generation',
        worker_module.TpModelWorker.forward_batch_generation)
    runner = runner_module.ModelRunner()
    runner_module.ModelRunner.forward = observer.wrap(
        window.RUNNER, 'ModelRunner.forward', runner_module.ModelRunner.forward)
    worker_module.ModelRunner = lambda: runner

    def one(rid, header):
        obj = io.GenerateReqInput()
        obj.rid = rid
        manager._init_req_state(obj, types.SimpleNamespace(scope=scope))
        return worker.forward_batch_generation(batch_module.ScheduleBatch([batch_module.Req(rid)]))

    one('EXAMPLE-before', b'before')
    one('EXAMPLE-during', b'during')
    stamps = [stamp for _, _, stamp in events]
    started = min(stamps) - 10
    asgi = [('SG_IDENTITY_ASGI', {'phase': 'APP_ENTER',
                                  'asgi_request_hmac_sha256': request_hmac,
                                  'asgi_invocation_hmac_sha256': invocation_hmac,
                                  'more_body': None, 'output_delivery_verified': False}, started),
            ('SG_IDENTITY_ASGI', {'phase': 'APP_RETURN',
                                  'asgi_request_hmac_sha256': request_hmac,
                                  'asgi_invocation_hmac_sha256': invocation_hmac,
                                  'more_body': False, 'output_delivery_verified': False},
             max(stamps) + 10)]
    sources = {module: release['sources'][module.replace('.', '/') + '.py']['sha256']
               for module in (window.TOKENIZER, window.IO)}
    for module in (window.WORKER, window.RUNNER, window.BATCH):
        sources[module] = scheduler_release(version)['sources'][module.replace('.', '/') + '.py']['sha256']
    header = {
        'schema': window.SCHEMA, 'profile': prepared['profile'],
        'commit': prepared['source_commit_claim'], 'session': prepared['session'],
        'settings_sha256': prepared['assets']['request-identity-lif07-settings.json']['sha256'],
        'sensor_sha256': prepared['assets']['guard_lif07_window_sensor.py']['sha256'],
        'request_key_sha256': prepared['private_files']['request-identity-lif07-key.json']['sha256'],
        'context': CONTEXT, 'producer_authenticated': False,
    }
    rows = [('START', header, started)]
    for module, digest in sources.items():
        rows.append(('MODULE', {'module': module, 'verified': True, 'source_sha256': digest,
                                'code_sha256': 'c' * 64}, started))
    rows.extend(asgi[:1])
    rows.extend(events)
    rows.extend(asgi[1:])
    rows.append(('END', {'reason': 'SEALED'}, max(stamps) + 20))
    raw, previous = b'', '0' * 64
    for seq, (event, payload, stamp) in enumerate(rows):
        line = canonical({'seq': seq, 'event': event, 'monotonic_ns': stamp,
                          'previous_sha256': previous, 'payload': payload})
        raw += line
        previous = hashlib.sha256(line).hexdigest()
    return raw, prepared, key, events, request_hmac, invocation_hmac


def approved_input(prepared, events, request_hmac, native_request_hmac=None, *, before_violation=True):
    stamps = [stamp for _, _, stamp in events]
    start, finish = min(stamps) - 10, max(stamps) + 10
    return {
        'schema': 'guard-sglang-lif07-request-window-input/1',
        'version': prepared['version'], 'environment_sha256': sha256_hex(canonical_json(ENV)),
        'target_sha256': 'b' * 64, 'session': prepared['session'], 'context': CONTEXT,
        'approved_by': 'EXAMPLE-operator', 'approved_at': '2026-12-12T00:00:00Z',
        'valid_from_ns': start - 100, 'valid_to_ns': finish + 100,
        'windows': {'before': [start - 100, start - 1], 'during': [start, finish],
                    'after': [finish + 1, finish + 100]},
        'gate_decisions': [
            {'asgi_request_hmac_sha256': request_hmac, 'window': 'during', 'decision': 'ALLOW',
             'observed_ns': finish - 1, 'source_module': 'EXAMPLE-gateway',
             'source_sha256': 'e' * 64, 'kind': 'http_gate',
             'native_request_hmac_sha256': native_request_hmac},
            {'asgi_request_hmac_sha256': request_hmac, 'window': 'during', 'decision': 'ALLOW',
             'observed_ns': start, 'source_module': 'EXAMPLE-readiness',
             'source_sha256': 'f' * 64, 'kind': 'readiness_poll',
             'native_request_hmac_sha256': native_request_hmac},
        ],
        'producer_authenticated': False,
    }


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_existing_lif07_key_binds_assignment_and_actual_worker_receive(version, monkeypatch):
    raw, prepared, key, events, request_hmac, _ = recording(version, monkeypatch)
    _, summary = parse_window_recording(raw, prepared)
    assert summary['observed_assignment_count'] == 2
    assert summary['observed_worker_receive_count'] == 2
    assert summary['observed_runner_call_count'] == 2
    assert summary['producer_authenticated'] is summary['gate_decision_verified'] is False
    assert b'EXAMPLE-before' not in raw
    assert key not in raw


def test_tokenizer_and_worker_recordings_are_joined_on_one_boot_clock(monkeypatch):
    raw, prepared, _, events, request_hmac, _ = recording('0.5.23', monkeypatch)
    tokenizer_raw, worker_raw = _split(raw)
    _, summary = parse_window_recordings([tokenizer_raw, worker_raw], prepared)
    assert summary['cross_process_worker_receive_verified'] is True
    assert summary['context']['pid'] == CONTEXT['pid']
    assert len({row['context']['pid'] for row in summary['worker_receives']}) == 1
    native = summary['assignments'][-1]['native_request_hmac_sha256']
    approved = approved_input(prepared, events, request_hmac, native)
    value = request_window_evidence_inputs([tokenizer_raw, worker_raw], prepared, approved,
                                           environment_ref=ENV, target_sha256='b' * 64)
    assert value['review']['same_boot_and_worker_clock_verified'] is True
    during = [step for step in value['review']['request_window_steps'] if step['window'] == 'during']
    assert during and during[0]['actual_worker_receive_observed'] is True
    assert 'worker_receive_clock_unverified' not in value['review']['missing']


def test_explicit_window_and_http_gate_are_required_and_readiness_poll_is_not_admission(monkeypatch):
    version = '0.5.23'
    raw, prepared, _, events, request_hmac, _ = recording(version, monkeypatch)
    summary = parse_window_recording(raw, prepared)[1]
    native = summary['assignments'][-1]['native_request_hmac_sha256']
    approved = approved_input(prepared, events, request_hmac, native)
    value = request_window_evidence_inputs(raw, prepared, approved, environment_ref=ENV,
                                           target_sha256='b' * 64,
                                           required_readiness_items=['actual_worker_receive'])
    review = value['review']
    assert review['same_boot_and_worker_clock_verified']
    assert review['readiness_poll_is_not_admission']
    assert len(review['readiness_poll_rows']) == 1
    assert review['request_window_steps']
    assert not review['violations']
    assert value['observations']['activation_scope_complete']['value'] is False
    assert value['observations']['init_service_gate_verified']['value'] is False
    assert 'actual_engine_receive_and_rank0_assignment' in review['missing']


def test_mixed_boot_clock_or_readiness_only_input_cannot_become_a_gate(monkeypatch):
    version = '0.5.23'
    raw, prepared, _, events, request_hmac, _ = recording(version, monkeypatch)
    approved = approved_input(prepared, events, request_hmac)
    approved['context'] = {**approved['context'], 'boot_sha256': '9' * 64}
    with pytest.raises(ValueError, match='SGLANG_LIF07_WINDOW_INPUT_INVALID'):
        review_request_window(parse_window_recording(raw, prepared)[1], prepared, approved)
    second = approved_input(prepared, events, request_hmac)
    second['gate_decisions'] = [row for row in second['gate_decisions'] if row['kind'] == 'readiness_poll']
    with pytest.raises(ValueError, match='SGLANG_LIF07_WINDOW_INPUT_INVALID'):
        review_request_window(parse_window_recording(raw, prepared)[1], prepared, second)


def test_before_window_worker_receive_is_a_confirmed_candidate_violation(monkeypatch):
    version = '0.5.23'
    raw, prepared, _, events, request_hmac, _ = recording(version, monkeypatch)
    summary = parse_window_recording(raw, prepared)[1]
    native = summary['assignments'][0]['native_request_hmac_sha256']
    approved = approved_input(prepared, events, request_hmac, native)
    # Move the approved during window after the observed worker receives so
    # the same actual receive is a before-window event.
    stamps = [stamp for _, _, stamp in events]
    shifted = {**approved, 'windows': {
        'before': [min(stamps) - 100, max(stamps) + 1],
        'during': [max(stamps) + 2, max(stamps) + 50],
        'after': [max(stamps) + 51, max(stamps) + 100]}}
    shifted['valid_from_ns'] = min(stamps) - 200
    shifted['valid_to_ns'] = max(stamps) + 200
    shifted['gate_decisions'] = [{
        'asgi_request_hmac_sha256': request_hmac, 'window': 'before', 'decision': 'REJECT',
        'observed_ns': max(stamps), 'source_module': 'EXAMPLE-gateway',
        'source_sha256': 'e' * 64, 'kind': 'http_gate',
        'native_request_hmac_sha256': native}]
    review = review_request_window(summary, prepared, shifted)
    assert any(row['reason'] == 'request_reached_worker_before_ready_window'
               for row in review['violations'])


def _rewire(entries, context):
    entries = deepcopy(entries)
    entries[0]['payload'] = {**entries[0]['payload'], 'context': context}
    raw, previous = b'', '0' * 64
    for seq, row in enumerate(entries):
        row['seq'] = seq
        row['previous_sha256'] = previous
        line = canonical(row)
        raw += line
        previous = hashlib.sha256(line).hexdigest()
    return raw


def _split(raw):
    rows = [json.loads(line) for line in raw.splitlines()]
    start, end = rows[0], rows[-1]
    start['payload'] = dict(start['payload'])
    body = [row for row in rows[1:-1]]
    modules = [row for row in body if row['event'] == 'MODULE']
    tokenizer = modules + [row for row in body if row['event'] == 'SG_IDENTITY_ASGI' or
                           row['event'] == 'SG_LIF07_WINDOW'
                           and row['payload']['point'] == 'TokenizerManager._init_req_state']
    worker = modules + [row for row in body if row['event'] == 'SG_LIF07_WINDOW'
                        and row['payload']['point'] != 'TokenizerManager._init_req_state']
    def one(entries, context, end_stamp):
        ordered = [start, *sorted(entries, key=lambda row: row['monotonic_ns']),
                   {**end, 'monotonic_ns': end_stamp}]
        return _rewire(ordered, context)
    tokenizer_context = CONTEXT
    worker_context = {**CONTEXT, 'pid': CONTEXT['pid'] + 1, 'start_ticks': 2}
    tokenizer_raw = one(tokenizer, tokenizer_context, max(row['monotonic_ns'] for row in tokenizer) + 20)
    worker_raw = one(worker, worker_context, max(row['monotonic_ns'] for row in worker) + 20)
    return tokenizer_raw, worker_raw


def test_preengine_session_reuses_the_existing_lif07_key_and_window_asset():
    from guard_sglang.native_c import sglang_request_identity_preparation as identity_prep

    _, private, admission = identity_prep.candidate_session('0.5.23', slot='lif07')
    assets, private2, prepared = prep.adopt_admission('0.5.23', admission, private)
    contract = prep.bootstrap_contract(prepared)
    assert private2 == private and prepared['admission'] == admission
    assert contract['key_filename'] == 'request-identity-lif07-key.json'
    assert contract['same_existing_identity_key'] is True
    assert contract['key_sha256'] == prepared['private_files']['request-identity-lif07-key.json']['sha256']
    assert contract['sensor_asset'] in assets
    assert b'key_hex' not in canonical_json(contract) and b'key_hex' not in canonical_json(prepared)
    changed = deepcopy(prepared)
    changed['admission']['slot'] = 'lif10'
    with pytest.raises(ValueError, match='SGLANG_LIF07_WINDOW_SESSION_UNVERIFIED'):
        prep.validate_session(changed)


def test_unknown_event_and_duplicate_operation_are_rejected(monkeypatch):
    version = '0.5.23'
    raw, prepared, _, _, _, _ = recording(version, monkeypatch)
    lines = raw.splitlines(keepends=True)
    index = next(index for index, line in enumerate(lines) if b'SG_IDENTITY_ASGI' in line)
    lines[index] = lines[index].replace(b'"SG_IDENTITY_ASGI"', b'"SG_UNKNOWN"')
    with pytest.raises(ValueError):
        parse_window_recording(b''.join(lines), prepared)
