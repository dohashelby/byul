"""R10 IPC layout regression. Synthetic slots are not an installed-image run."""
import asyncio
import json
import types

import pytest

from guard.adapters import sglang_request_identity_sensor as identity
from guard.adapters import sglang_scheduler_flow_sensor as scheduler
from tests.test_sglang_combined_bootstrap import fixture, loaded, IO, TM, HTTP_SOURCE
from tests.test_sglang_request_flow import TM_SOURCE
from tests.test_sglang_scheduler_flow import BATCH_SOURCE, SCHED_SOURCE


IO_SLOTS = b'''class GenerateReqInput: pass
class EmbeddingReqInput: pass
class BaseReq:
    __slots__ = ('rid',)
class AbortReq(BaseReq):
    __slots__ = ('abort_all',)
    def __init__(self, rid, abort_all=False): self.rid, self.abort_all = rid, abort_all
class BaseBatchReq:
    __slots__ = ('rids',)
class BatchStrOutput(BaseBatchReq):
    __slots__ = ('finished_reasons', 'output_strs', 'output_ids')
class BatchTokenIDOutput(BaseBatchReq):
    __slots__ = ('finished_reasons',)
class BatchEmbeddingOutput(BaseBatchReq):
    __slots__ = ('finished_reasons',)
'''


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_slotted_ipc_abort_and_output_reach_both_existing_sensors(monkeypatch, tmp_path, version):
    module, _, _, _, bases, writers, _ = fixture(monkeypatch, version,
        include_request_flow=True, include_scheduler_flow=True)
    module.install()
    io = loaded(monkeypatch, module, tmp_path, IO, IO_SLOTS, bases)
    tm = loaded(monkeypatch, module, tmp_path, TM, TM_SOURCE, bases)
    tm.AbortReq = io.AbortReq
    batch = loaded(monkeypatch, module, tmp_path, scheduler.BATCH, BATCH_SOURCE, bases)
    sc = loaded(monkeypatch, module, tmp_path, scheduler.SCHED, SCHED_SOURCE, bases)
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    manager = tm.TokenizerManager()
    rid = 'EXAMPLE_PRIVATE_NATIVE_RID'
    req = batch.Req(rid, 7)
    owner = sc.Scheduler([], [req])

    class Secret:
        def __iter__(self): pytest.fail('private payload iterated')
        def __len__(self): pytest.fail('private payload length read')
        def __bool__(self): pytest.fail('private payload truth tested')
        def __str__(self): pytest.fail('private payload stringified')

    async def app(scope, receive, send):
        obj = io.GenerateReqInput(); obj.rid = rid
        assert manager._init_req_state(obj, types.SimpleNamespace(scope=scope)) is obj
        assert manager.abort_request(rid) == 'EXAMPLE_NATIVE_RETURN'
        owner.abort_request(io.AbortReq(rid))
        output = io.BatchStrOutput(); output.rids = [rid]
        output.finished_reasons = [Secret()]
        output.output_strs = output.output_ids = Secret()
        assert await manager._handle_batch_output(output) is output

    chain = app
    for entry in reversed(http.app.user_middleware): chain = entry.cls(chain)
    async def unused(*args): pytest.fail('unexpected ASGI callback')
    asyncio.run(chain({'type': 'http', 'method': 'POST', 'path': '/v1/completions',
        'headers': [(b'x-request-id', b'byul-lif10-owned')]}, unused, unused))
    flow = {p['point']: p for e, p in writers['lif10'].events if e == 'SG_REQUEST_FLOW' and p['phase'] == 'RETURN'}
    dispatch = flow['TokenizerManager._dispatch_to_scheduler']
    assert dispatch['selection_complete'] and dispatch['abort_all'] is False
    assert dispatch['requests'][0]['abort_sent'] is True
    output = flow['TokenizerManager._handle_batch_output']
    assert output['selection_complete'] and output['requests'][0]['state_present'] is False
    assert output['requests'][0]['output_finished'] is True
    abort = next(p for e, p in writers['lif10'].events if e == 'SG_SCHEDULER_FLOW'
        and p['point'] == 'Scheduler.abort_request' and p['phase'] == 'RETURN')
    assert abort['abort_all'] is False and abort['abort_prefix_hmac_sha256']
    assert abort['requests'][0]['matches_abort_target'] is True
    assert abort['requests'][0]['to_finish_present'] is True
    assert all(not p['gpu_resource_release_verified'] for p in flow.values())
    assert rid not in json.dumps(writers['lif10'].events)


def test_only_exact_reviewed_io_classes_and_builtin_members_are_read(monkeypatch):
    io = types.ModuleType(IO)
    exec(IO_SLOTS, vars(io))
    monkeypatch.setitem(identity.sys.modules, IO, io)
    value = io.AbortReq('EXAMPLE-rid')
    assert identity._fields(value) == {'rid': 'EXAMPLE-rid', 'abort_all': False}
    class Foreign(io.AbortReq):
        __slots__ = ()
    assert identity._fields(Foreign('EXAMPLE-rid')) == {}
    class Descriptor:
        def __get__(self, obj, cls): pytest.fail('custom descriptor executed')
    monkeypatch.setattr(io.AbortReq, 'abort_all', Descriptor())
    assert identity._fields(value) == {'rid': 'EXAMPLE-rid'}


def test_pinned_sources_use_inherited_ipc_fields_in_both_versions():
    import ast
    from pathlib import Path
    for version in ('0.5.22', '0.5.23'):
        tree = ast.parse((Path(__file__).parent / 'fixtures' / ('sglang-' + version) / 'io_struct.py').read_bytes())
        classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
        for name, base, field in [('AbortReq', 'BaseReq', 'abort_all'),
                                 ('BatchStrOutput', 'BaseBatchReq', 'finished_reasons'),
                                 ('BatchTokenIDOutput', 'BaseBatchReq', 'finished_reasons'),
                                 ('BatchEmbeddingOutput', 'BaseBatchReq', 'finished_reasons')]:
            assert any(isinstance(b, ast.Name) and b.id == base for b in classes[name].bases)
            assert any(isinstance(n, ast.AnnAssign) and n.target.id == field for n in classes[name].body)
        assert ast.unparse(classes['BaseReq'].bases[0]) == 'msgspec.Struct'
        assert ast.unparse(classes['BaseBatchReq'].bases[0]) == 'msgspec.Struct'
