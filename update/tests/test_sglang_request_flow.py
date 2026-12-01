"""Opt-in native flow, closed parser and shared bootstrap; entirely EXAMPLE."""
import asyncio
from copy import deepcopy
import json
import types

import pytest

from guard.adapters import sglang_request_identity_sensor as identity
from guard.adapters.sglang_combined_preparation import candidate_session, validate_session
from guard.adapters.sglang_request_identity_recording import parse_recording
from tests.test_sglang_combined_bootstrap import fixture, loaded, IO, TM, HTTP_SOURCE
from tests.test_sglang_request_identity_recording import events, wire

IO_SOURCE = b'''class GenerateReqInput: pass
class EmbeddingReqInput: pass
class BatchStrOutput: pass
class BatchEmbeddingOutput: pass
class BatchTokenIDOutput: pass
class AbortReq:
    def __init__(self, rid, abort_all=False): self.rid, self.abort_all = rid, abort_all
'''
TM_SOURCE = b'''import asyncio
class ReqState:
    def __init__(self): self.abort_sent = False
    @property
    def output(self): raise AssertionError('EXAMPLE_PRIVATE_OUTPUT_PROPERTY')
class TokenizerManager:
    def __init__(self): self.rid_to_state = {}; self.sent = []
    def _init_req_state(self, obj, request=None):
        self.rid_to_state[obj.rid] = ReqState()
        return obj
    def abort_request(self, rid='', abort_all=False):
        self.rid_to_state[rid].abort_sent = True
        self._dispatch_to_scheduler(AbortReq(rid, abort_all))
        return 'EXAMPLE_NATIVE_RETURN'
    def _dispatch_to_scheduler(self, obj):
        self.sent.append(obj.rid)
        return obj
    async def _handle_batch_output(self, recv_obj):
        await asyncio.sleep(0)
        for rid, finished in zip(recv_obj.rids, recv_obj.finished_reasons):
            if finished is not None: self.rid_to_state.pop(rid, None)
        return recv_obj
'''


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_combined_flow_observes_abort_dispatch_and_finished_state_without_payload_reads(monkeypatch, tmp_path, version):
    module, assets, private, prepared, bases, writers, _ = fixture(monkeypatch, version, include_request_flow=True)
    assert prepared['schema'].endswith('/8') and validate_session(prepared) == assets
    assert len(private) == 3 and all(r['native_flow_enabled'] for r in prepared['request_identity'].values())
    module.install()
    io = loaded(monkeypatch, module, tmp_path, IO, IO_SOURCE, bases)
    tm = loaded(monkeypatch, module, tmp_path, TM, TM_SOURCE, bases)
    tm.AbortReq = io.AbortReq
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    manager = tm.TokenizerManager()
    native_id = 'EXAMPLE_PRIVATE_NATIVE_RID_9a22'
    class Secret:
        def __iter__(self): pytest.fail('token/output iterated')
        def __len__(self): pytest.fail('token/output length read')
        def __str__(self): pytest.fail('token/output stringified')
    async def app(scope, receive, send):
        obj = io.GenerateReqInput();obj.rid = native_id;obj.input_ids = Secret();obj.text = Secret()
        assert manager._init_req_state(obj, types.SimpleNamespace(scope=scope)) is obj
        assert manager.abort_request(native_id) == 'EXAMPLE_NATIVE_RETURN'
        batch = io.BatchStrOutput();batch.rids = [native_id];batch.finished_reasons = [Secret()]
        batch.output_strs = Secret();batch.output_ids = Secret()
        assert await manager._handle_batch_output(batch) is batch
    chain = app
    for entry in reversed(http.app.user_middleware): chain = entry.cls(chain)
    async def unused(*args): pytest.fail('ASGI callback added')
    asyncio.run(chain({'type': 'http', 'method': 'POST', 'path': '/v1/completions',
        'headers': [(b'x-request-id', b'byul-lif10-owned')]}, unused, unused))
    assert manager.sent == [native_id] and not manager.rid_to_state
    selected = writers['lif10'].events
    flow = [p for e, p in selected if e == 'SG_REQUEST_FLOW']
    assert len(flow) == 6 and all(not p['worker_connection_verified'] for p in flow)
    returned = {p['point']: p for p in flow if p['phase'] == 'RETURN'}
    assert returned['TokenizerManager.abort_request']['requests'][0]['abort_sent'] is True
    assert returned['TokenizerManager._dispatch_to_scheduler']['parent_operation'] == returned['TokenizerManager.abort_request']['operation']
    assert returned['TokenizerManager._handle_batch_output']['requests'][0]['state_present'] is False
    assert returned['TokenizerManager._handle_batch_output']['requests'][0]['output_finished'] is True
    assert all(not p['output_delivery_verified'] and not p['gpu_resource_release_verified'] for p in flow)
    assert native_id not in json.dumps(selected) and 'EXAMPLE_PRIVATE_OUTPUT_PROPERTY' not in json.dumps(selected)
    # Other independent keys may record background native metadata; they cannot
    # invent an ASGI-to-assignment association for this request.
    assert not any(e == 'SG_ASSIGNMENT' for e, _ in writers['req12'].events)
    for slot, writer in writers.items():
        if slot != 'profiler':
            prefix = events(prepared['request_identity'][slot])[:3]
            captured = [(e, p) for e, p in writer.events if e in {'SG_IDENTITY_ASGI', 'SG_ASSIGNMENT', 'SG_REQUEST_FLOW'}]
            _, summary = parse_recording(wire(prefix + captured + [('END', {'reason': 'SEALED'})]), prepared['request_identity'][slot])
            assert summary['observed_native_flow_count'] == 3
            assert summary['gpu_resource_release_verified'] is summary['output_delivery_verified'] is False


def recording():
    _, _, combined = candidate_session('0.5.23', include_request_flow=True)
    prepared = combined['request_identity']['lif10'];values = events(prepared)
    p = {'point': 'TokenizerManager.abort_request', 'source_module': identity.SOURCE_MODULE,
        'source_verified': True, 'operation': 2, 'parent_operation': None,
        'native_owner_hmac_sha256': '9' * 64, 'asgi_request_hmac_sha256': 'e' * 64,
        'asgi_invocation_hmac_sha256': 'f' * 64, 'asgi_context_closed': False,
        'abort_all': False, 'selection_complete': True, 'worker_connection_verified': False,
        'output_delivery_verified': False, 'gpu_resource_release_verified': False,
        'phase': 'CALL', 'requests': [{'native_request_hmac_sha256': 'a' * 64,
            'state_present': True, 'native_state_hmac_sha256': '7' * 64, 'abort_sent': False, 'output_finished': None}]}
    after = deepcopy(p);after['phase'] = 'RETURN';after['requests'][0]['abort_sent'] = True
    values[6:6] = [('SG_REQUEST_FLOW', p), ('SG_REQUEST_FLOW', after)]
    return prepared, values


@pytest.mark.parametrize('damage', ['extra-output', 'new-rid', 'bad-parent', 'worker-claim', 'bad-state', 'point-list'])
def test_parser_rejects_foreign_flow_or_unsupported_claims(damage):
    prepared, values = recording();p=values[7][1]
    if damage == 'extra-output': p['output'] = 'EXAMPLE_SECRET'
    if damage == 'new-rid': p['requests'][0]['native_request_hmac_sha256'] = '8' * 64
    if damage == 'bad-parent': values[6][1]['parent_operation'] = 999
    if damage == 'worker-claim': p['worker_connection_verified'] = True
    if damage == 'bad-state': p['requests'][0]['native_state_hmac_sha256'] = None
    if damage == 'point-list': p['point'] = []
    with pytest.raises(ValueError): parse_recording(wire(values), prepared)


def test_profile_and_source_gaps_do_not_become_cancellation_or_delivery_proof():
    prepared, values = recording()
    _, summary = parse_recording(wire(values), prepared)
    assert summary['observed_native_flow_count'] == 1 and not summary['whole_check_complete']
    assert summary['native_flow'][0]['source_pair_verified']
    values[6][1]['source_verified'] = values[7][1]['source_verified'] = False
    _, summary = parse_recording(wire(values), prepared)
    assert not summary['native_flow'][0]['source_pair_verified'] and 'request_flow_source_unverified' in summary['gaps']
    _, _, legacy = candidate_session('0.5.23')
    assert not any(r.get('native_flow_enabled') for r in legacy['request_identity'].values())
    forged = deepcopy(legacy);forged['native_request_flow_integrated'] = True
    with pytest.raises(ValueError): validate_session(forged)


def test_closed_asgi_context_is_retained_as_closed_without_delivery_claim():
    prepared, values = recording()
    returned = values.pop(7)
    returned[1]['asgi_context_closed'] = True
    values.insert(8, returned)
    _, summary = parse_recording(wire(values), prepared)
    assert summary['native_flow'][0]['asgi_context_closed'] is True
    assert summary['native_flow'][0]['source_pair_verified'] is True
    assert summary['output_delivery_verified'] is summary['whole_check_complete'] is False


def test_sealed_flow_observer_only_qualifies_source_and_keeps_other_wrappers(monkeypatch, tmp_path):
    module, _, _, _, bases, writers, _ = fixture(monkeypatch, '0.5.23', closed=('req12',), include_request_flow=True)
    module.install()
    io = loaded(monkeypatch, module, tmp_path, IO, IO_SOURCE, bases)
    tm = loaded(monkeypatch, module, tmp_path, TM, TM_SOURCE, bases);tm.AbortReq = io.AbortReq
    manager = tm.TokenizerManager();manager.rid_to_state['EXAMPLE-owned'] = tm.ReqState()
    manager.abort_request('EXAMPLE-owned')
    batch = io.BatchStrOutput();batch.rids = ['EXAMPLE-owned'];batch.finished_reasons = [object()]
    asyncio.run(manager._handle_batch_output(batch))
    assert module._OBSERVERS['req12']._BASE.SESSION_SEALED is True and 'req12' not in writers
    assert manager.sent == ['EXAMPLE-owned'] and not manager.rid_to_state
    assert all(len([p for e, p in writers[slot].events if e == 'SG_REQUEST_FLOW']) == 6 for slot in ('lif10', 'lif12'))


def test_complete_combined_selection_keeps_independent_keys_and_opt_in_cli(monkeypatch, tmp_path, capsys):
    from tools import sglang_campaign
    from guard.adapters import sglang_combined_preparation as preparation
    flags = dict(include_log_integrity=True, include_initialization=True, include_usage_network=True,
        include_model_selection=True, include_input_path=True, include_request_flow=True)
    assets, private, prepared = candidate_session('0.5.23', **flags)
    assert validate_session(prepared) == assets and len(private) == 13
    assert 'guard_request_flow_sensor.py' in assets and prepared['native_request_flow_integrated']
    assert not any(raw in content for raw in private.values() for content in assets.values())
    def write(path, version, **kwargs):
        assert version == '0.5.23' and kwargs['include_request_flow'] is True and kwargs['include_input_path'] is True
        return prepared
    monkeypatch.setattr(preparation, 'write_session', write)
    assert sglang_campaign.main(['combined-session', '--version', '0.5.23', '--out', str(tmp_path / 'EXAMPLE'),
        '--include-request-flow', '--include-input-path']) is None
    result = json.loads(capsys.readouterr().out)
    assert result['public_assets'] == len(assets) and result['private_file_count'] == 13
    assert result['runtime_qualified'] is result['gpu_execution'] is False


@pytest.mark.parametrize('damage', ['flow-owner', 'flow-source', 'flow-invocation'])
def test_unbound_native_metadata_does_not_complete_an_opted_in_product_trial(tmp_path, monkeypatch, damage):
    from guard.adapters.engine_provider import get_provider
    from guard.executors.registry import build_executor
    from tests.test_sglang_record_consumers import PACK
    from tests.test_sglang_request_identity_control import world
    env, _, _, cfg, _, values, runner, _, _ = world(tmp_path, monkeypatch, '0.5.23', 'LIF-10',
        damage=damage, include_request_flow=True)
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-10'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status.value == 'ABORTED' and draft.observations['activation_violations'].value is None
    assert draft.observations['activation_scope_complete'].value is False
    assert all(not t['native_flow_candidates'] for t in draft.observations['activation_steps'].value)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['LIF-10', 'LIF-12', 'REQ-12'])
def test_native_flow_product_cli_roundtrip_keeps_qualified_associations_and_remaining_gaps(tmp_path, monkeypatch, version, cid):
    from guard.store import Store
    import tests.test_sglang_request_identity_control as existing
    original = existing.world
    def selected(*args, **kwargs):
        return original(*args, **kwargs, include_request_flow=True)
    monkeypatch.setattr(existing, 'world', selected)
    existing.test_cli_roundtrip_keeps_candidate_gaps_and_private_keys_out_of_bundle(tmp_path, monkeypatch, version, cid)
    evd, = Store(tmp_path / 'store').find_latest('EVD', lambda o: True)
    trials = evd.observations['activation_steps'].value
    assert all(t['native_flow_candidates'] for t in trials)
    closed = next(t for t in trials if t['case_id'] == 'disconnect')
    assert {r['point'] for r in closed['native_flow_candidates']} == {
        'TokenizerManager.abort_request', 'TokenizerManager._dispatch_to_scheduler', 'TokenizerManager._handle_batch_output'}
    assert all(r['assignment_invocation_hmac_sha256'] and r['actual_worker_or_output_delivery_verified'] is False
        for t in trials for r in t['native_flow_candidates'])
    assert evd.observations['activation_scope_complete'].value is False
    assert evd.observations['activation_violations'].value is None
