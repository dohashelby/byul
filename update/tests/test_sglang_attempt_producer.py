"""#196 request-attempt의 첫 SGLang 생산자: SGLang v0.5.22 고정 소스 → 관측 행 → 공통 계약 기록.

실제 SGLang 소스 bytes(테스트 고정 자료)의 함수 코드를 CPU 협력 객체와 함께 감싼다. 배포된 엔진·GPU가 아니다.
"""
import ast
from dataclasses import dataclass
import enum
from pathlib import Path
from types import CodeType, FunctionType, ModuleType, SimpleNamespace

import pytest

from guard.adapters import sglang_attempt_callback as attempt
from guard.adapters import vllm_attempt_callback as vllm_attempt
from guard.collectors import gpu_common_inputs as contract
from guard.collectors import gpu_input_producers as vllm_producers
from guard.collectors import sglang_input_producers as producers
from guard.models import sha256_hex

FIXTURES = Path(__file__).parent / 'fixtures/sglang-v0.5.22'
FILES = {attempt.SCHEDULER: 'scheduler', attempt.BATCH: 'schedule_batch', attempt.RESULT: 'batch_result_processor',
         attempt.POOL: 'memory_pool'}
ENV = {'kind': 'ENV', 'id': 'ENV-EXAMPLE', 'revision': 1, 'sha256': 'a' * 64}
SCOPE = {'environment_ref': ENV, 'target_sha256': 'b' * 64, 'prepared_sha256': 'c' * 64, 'session': 'd' * 32}
POD = {'pod_uid': '10000000-0000-0000-0000-000000000001', 'container_id': 'containerd://' + 'e' * 64, 'restart_count': 0}
R1, R2 = '1' * 64, '2' * 64
PRIVATE = 'private-request-id-and-prompt-7731'
Mode = enum.Enum('DisaggregationMode', 'NULL PREFILL DECODE')


def source_module(name, tmp_path, raw=None):
    raw = raw if raw is not None else (FIXTURES / (FILES[name] + '.py.txt')).read_bytes()
    path = tmp_path / (FILES[name] + '.py'); path.write_bytes(raw)
    module = ModuleType(name); module.__file__ = str(path)
    codes = {}
    def visit(code):
        codes[code.co_qualname] = code
        for child in code.co_consts:
            if type(child) is CodeType: visit(child)
    visit(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0))
    for point in attempt.TARGETS[name]:
        owner, method = point.split('.')
        cls = vars(module).setdefault(owner, type(owner, (), {'__module__': name}))
        setattr(cls, method, FunctionType(codes[point], vars(module), method, _defaults(raw, owner, method)))
    return module


def _defaults(raw, owner, method):
    """코드 객체만으로는 기본 인자가 없다. 원 소스의 리터럴 기본값만 되살린다(실제 엔진의 호출 형태와 같게)."""
    for node in ast.parse(raw).body:
        if isinstance(node, ast.ClassDef) and node.name == owner:
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == method:
                    return tuple(ast.literal_eval(d) for d in item.args.defaults) or None
    return None


def new_observer():
    return attempt.SGLangAttemptObserver('a' * 32, context_provider=lambda: {'pid': 1, 'fixture': True})


def install(observer, module):
    for point in attempt.TARGETS[module.__name__]:
        owner, method = point.split('.')
        setattr(vars(module)[owner], method, observer.wrap(module, point))


def test_pins_are_the_exact_tag_source_bytes():
    for name, stem in FILES.items():
        raw = (FIXTURES / (stem + '.py.txt')).read_bytes()
        assert sha256_hex(raw) == attempt.SOURCE_SHA[name]
        if len(raw) > 131072:
            assert attempt.SOURCE_BYTES[attempt.SOURCE_SHA[name]] == len(raw)
    # vLLM 표와 섞지 않는다: SGLang 고정값은 관측기 자기 표에만 있다.
    assert not set(attempt.SOURCE_SHA) & set(attempt.cache.base.SOURCE_SHA)
    assert not set(attempt.SOURCE_BYTES) & set(attempt.cache.SOURCE_BYTES)


def test_every_target_qualifies_against_the_real_source_and_nothing_else(tmp_path):
    observer = new_observer()
    for name in FILES:
        module = source_module(name, tmp_path)
        for point in attempt.TARGETS[name]:
            assert callable(observer.wrap(module, point))
    # 한 바이트만 달라도 감싸지 않는다(다음 버전이 나오면 자동으로 미지원이 된다).
    raw = (FIXTURES / 'memory_pool.py.txt').read_bytes() + b'# changed\n'
    other = tmp_path / 'tampered'; other.mkdir()
    tampered = source_module(attempt.POOL, other, raw)
    with pytest.raises(ValueError):
        observer.wrap(tampered, 'ReqToTokenPool.free')
    # 소스는 맞아도 함수 코드가 다르면 거부한다.
    module = source_module(attempt.POOL, tmp_path)
    module.ReqToTokenPool.free = FunctionType(compile('def free(self, req): pass', 'x', 'exec').co_consts[0], vars(module))
    with pytest.raises(ValueError, match='CACHE_CALLBACK_ENTRY_UNSUPPORTED'):
        observer.wrap(module, 'ReqToTokenPool.free')


@dataclass(slots=True)
class Plan:
    batch_to_run: object
    running_batch: object


class FINISH_LENGTH:
    pass


class FINISH_ABORT:
    pass


def request(rid, *, prefix=0, end=8):
    return SimpleNamespace(rid=rid, prefix_len=prefix, extend_end=end, finished_reason=None,
                           time_stats=SimpleNamespace(set_wait_queue_entry_time=lambda: None),
                           kv=SimpleNamespace(holds_kv=True, req_pool_idx=3), prompt=PRIVATE)


@pytest.fixture
def world(tmp_path):
    scheduler_module = source_module(attempt.SCHEDULER, tmp_path)
    pool_module = source_module(attempt.POOL, tmp_path)
    scheduler_module.DisaggregationMode = Mode
    scheduler_module.NextBatchPlan = Plan
    observer = new_observer()
    install(observer, scheduler_module); install(observer, pool_module)
    scheduler = scheduler_module.Scheduler()
    freed = []
    vars(scheduler).update(tp_rank=0, disaggregation_mode=Mode.NULL, max_prefill_tokens=16384, waiting_queue=[],
                           processed_tokens_counter=0, prefill_delayer=None,
                           _set_or_validate_priority=lambda req: True, _abort_on_queued_limit=lambda req: False,
                           _prefetch_kvcache=lambda req: None)
    pool = pool_module.ReqToTokenPool(); pool.free_rows = freed.extend
    return SimpleNamespace(scheduler=scheduler, pool=pool, freed=freed, observer=observer)


def test_real_queue_prefill_and_free_bodies_run_unchanged_and_leave_only_fingerprints(world):
    req = request(PRIVATE)
    world.scheduler._add_request_to_queue(req)
    assert world.scheduler.waiting_queue == [req]  # 원 함수가 그대로 돌았다
    batch = SimpleNamespace(reqs=[req])
    world.scheduler._get_new_batch_prefill_raw = lambda prefill_delayer_single_pass, running_batch: (batch, running_batch)
    plan = world.scheduler.get_new_batch_prefill(running_batch='running')
    assert plan.batch_to_run is batch and plan.running_batch == 'running'
    req.finished_reason = FINISH_LENGTH()
    world.pool.free(req)
    assert world.freed == [3] and req.kv.req_pool_idx is None
    report = world.observer.report()
    returned = {e['point']: e for e in report['events'] if e['phase'] == 'RETURN'}
    queue = returned['Scheduler._add_request_to_queue']['fields']
    assert queue['queued'] is True and queue['is_retracted'] is False and queue['tp_rank'] == 0
    assert queue['disaggregation_mode'] == 'NULL'
    prefill = returned['Scheduler.get_new_batch_prefill']['fields']
    assert prefill['budget_tokens'] == 16384 and prefill['scheduled'][0]['tokens'] == 8
    calls = [e for e in report['events'] if e['phase'] == 'CALL' and e['point'] == 'ReqToTokenPool.free']
    assert calls[0]['fields']['finish'] == 'FINISH_LENGTH'
    assert all(e['entry_qualified_before'] for e in report['events']) and report['missing'] == []
    assert PRIVATE not in str(report)
    rid = queue['request_sha256']
    assert len(rid) == 64 and prefill['scheduled'][0]['request_sha256'] == rid


def test_unsupported_serving_modes_leave_gaps_instead_of_rows(world):
    world.scheduler.disaggregation_mode = Mode.PREFILL
    world.scheduler.disagg_prefill_bootstrap_queue = SimpleNamespace(add=lambda req, heads: None)
    world.scheduler.model_config = SimpleNamespace(num_key_value_heads=8)
    req = request('r'); req.time_stats.set_prefill_bootstrap_queue_entry_time = lambda: None
    world.scheduler._add_request_to_queue(req)
    assert 'SGLANG_ATTEMPT_DISAGGREGATION_UNSUPPORTED' in world.observer.report()['missing']
    obs = new_observer()
    batch = SimpleNamespace(reqs=[request('r')], spec_algorithm=SimpleNamespace(name='EAGLE'))
    row = obs._snapshot('ScheduleBatch.prepare_for_decode', (batch,), {}, None, True)
    assert row['speculative'] == 'EAGLE' and 'SGLANG_ATTEMPT_SPECULATIVE_UNSUPPORTED' in obs.gaps


def test_snapshots_for_allocation_retraction_and_fence_read_only_ids_and_counts():
    obs = new_observer()
    one, two = request('one', prefix=4, end=12), request('two')
    batch = SimpleNamespace(reqs=[one, two], spec_algorithm=SimpleNamespace(name='NONE'))
    extend = obs._snapshot('ScheduleBatch.prepare_for_extend', (batch,), {}, None, True)
    assert [o['tokens'] for o in extend['owned']] == [8, 8]
    decode = obs._snapshot('ScheduleBatch.prepare_for_decode', (batch,), {}, None, True)
    assert len(decode['owned_request_sha256']) == 2 and decode['speculative'] == 'NONE'
    retract = obs._snapshot('ScheduleBatch.retract_decode', (batch,), {}, ([two], 0.5, []), True)
    assert retract['retracted_request_sha256'] == [obs.fingerprint('two')]
    bad = obs._snapshot('ScheduleBatch.retract_decode', (batch,), {}, None, True)
    assert bad['retracted_request_sha256'] is None and 'SGLANG_ATTEMPT_RETRACT_SHAPE_UNAVAILABLE' in obs.gaps
    fence = obs._snapshot('SchedulerBatchResultProcessor.process_batch_result_decode', (object(), batch, object()), {}, None, True)
    assert fence['output_request_sha256'] == [obs.fingerprint('one'), obs.fingerprint('two')]
    one.finished_reason = FINISH_ABORT()
    assert obs._snapshot('ReqToTokenPool.free', (object(), one), {})['finish'] == 'FINISH_ABORT'
    assert obs._snapshot('ReqToTokenPool.free', (object(), two), {})['finish'] is None
    assert PRIVATE not in str([extend, decode, retract, fence])


def row(ns, point, phase, **fields):
    return {'schema': attempt.SCHEMA, 'point': point, 'phase': phase, 'entry_qualified_before': True,
            'entry_qualified_after': True, 'operation_finished_ns': ns, 'fields': fields}


def queue(ns, request, *, retracted=False, queued=True, rank=0):
    return row(ns, 'Scheduler._add_request_to_queue', 'RETURN', tp_rank=rank, disaggregation_mode='NULL',
               request_sha256=request, is_retracted=retracted, queued=queued)


def prefill(ns, request, tokens=8, rank=0):
    return row(ns, 'Scheduler.get_new_batch_prefill', 'RETURN', tp_rank=rank, disaggregation_mode='NULL',
               budget_tokens=16384, scheduled=[{'request_sha256': request, 'tokens': tokens}])


def lifecycle(request=R1, *, retract=False, abort=False, rank=0):
    # 실제 중첩 순서: prepare_for_extend는 get_new_batch_prefill 안에서, ReqToTokenPool.free는 결과 처리 안에서 끝난다.
    rows = [queue(1_000_000, request, rank=rank),
            row(1_900_000, 'ScheduleBatch.prepare_for_extend', 'RETURN', owned=[{'request_sha256': request, 'tokens': 8}]),
            prefill(2_000_000, request, rank=rank),
            row(3_000_000, 'SchedulerBatchResultProcessor.process_batch_result_prefill', 'RETURN', output_request_sha256=[request]),
            row(3_100_000, 'ScheduleBatch.prepare_for_decode', 'RETURN', speculative='NONE', owned_request_sha256=[request])]
    if retract:
        rows += [row(3_200_000, 'ReqToTokenPool.free', 'CALL', request_sha256=request, finish=None),
                 row(3_250_000, 'ReqToTokenPool.free', 'RETURN', request_sha256=request, finish=None),
                 row(3_300_000, 'ScheduleBatch.retract_decode', 'RETURN', retracted_request_sha256=[request]),
                 queue(3_400_000, request, retracted=True, rank=rank),
                 row(3_900_000, 'ScheduleBatch.prepare_for_extend', 'RETURN', owned=[{'request_sha256': request, 'tokens': 9}]),
                 prefill(4_000_000, request, 9, rank=rank)]
    rows += [row(5_000_000, 'ReqToTokenPool.free', 'CALL', request_sha256=request, finish='FINISH_ABORT' if abort else 'FINISH_LENGTH'),
             row(5_100_000, 'ReqToTokenPool.free', 'RETURN', request_sha256=request),
             row(5_200_000, 'SchedulerBatchResultProcessor.process_batch_result_decode', 'RETURN', output_request_sha256=[request])]
    return rows


def test_complete_lifecycle_is_a_valid_contract_record_that_stays_unsupported_until_registration(monkeypatch):
    monkeypatch.setattr(contract, 'SUPPORTED_PRODUCERS', {})
    record, result = producers.request_attempt_record([{'pid': 81, 'start_ticks': 2000, 'events': lifecycle()}], pod=POD, **SCOPE)
    assert [e['event'] for e in record['events']] == ['admitted', 'queued', 'kv_owned', 'budget', 'dequeued', 'gpu_fence',
                                                      'stage', 'kv_owned', 'finished', 'kv_released', 'gpu_fence']
    assert record['events'][4]['cost'] == 8 and record['events'][6]['stage'] == 'decode'
    assert all(e['kv_blocks'] is None for e in record['events'])  # SGLang은 token slot 단위다
    assert record['bindings'][0]['rank'] == 0 and record['bindings'][0]['worker_pid'] == 81
    assert record['completeness']['source_ended'] is True
    assert result['supported'] is False and result['gaps'] == ['GPU_INPUT_PRODUCER_UNSUPPORTED']
    producer = record['producer']
    monkeypatch.setitem(contract.SUPPORTED_PRODUCERS, (producer['name'], producer['version']), producer['source_sha256'])
    assert contract.validate(record, kind='request-attempt', **SCOPE)['complete'] is True


def test_retraction_releases_kv_without_finishing_and_opens_a_new_queued_attempt():
    record, result = producers.request_attempt_record([{'pid': 81, 'start_ticks': 2000, 'events': lifecycle(retract=True, abort=True)}],
                                                      pod=POD, **SCOPE)
    events = record['events']
    retry, = (e for e in events if e['event'] == 'retry')
    assert retry['retry_cause'] == 'preempted' and retry['next_attempt'] == 2 and retry['attempt'] == 1
    assert [(e['event'], e['attempt']) for e in events if e['event'] in ('kv_released', 'finished', 'abort')] == [
        ('kv_released', 1), ('abort', 2), ('kv_released', 2)]
    assert [e['attempt'] for e in events if e['event'] == 'queued'] == [1, 2]
    assert [e['attempt'] for e in events if e['event'] == 'dequeued'] == [1, 2]
    assert result['violation_candidates'] == []


def test_ranks_rejections_and_filters():
    # TP rank 1 scheduler의 같은 결정은 쓰지 않는다. rank를 못 읽으면 쓰지 않는다.
    events, bindings, codes = producers.request_attempt_events([
        {'pid': 81, 'start_ticks': 2000, 'events': lifecycle()},
        {'pid': 82, 'start_ticks': 2001, 'events': lifecycle(rank=1)},
        {'pid': 83, 'start_ticks': 2002, 'events': lifecycle(rank=None)}])
    assert [b['pid'] for b in bindings] == [81] and {e['binding'] for e in events} == {0}
    assert codes == ['SGLANG_ATTEMPT_NONZERO_RANK_IGNORED', 'SGLANG_ATTEMPT_RANK_UNOBSERVED']
    # 접수 단계에서 거부된 요청은 KV 반환이 없어 미완료로 남는다.
    record, result = producers.request_attempt_record(
        [{'pid': 81, 'start_ticks': 2000, 'events': [queue(1_000_000, R2, queued=False)]}], pod=POD, **SCOPE)
    assert [e['event'] for e in record['events']] == ['admitted', 'abort']
    assert record['completeness']['source_ended'] is False and 'GPU_INPUT_SOURCE_INCOMPLETE' in result['gaps']
    both = [{'pid': 81, 'start_ticks': 2000, 'events': lifecycle(R1) + lifecycle(R2)}]
    assert {e['request_sha256'] for e in producers.request_attempt_events(both, requests={R2})[0]} == {R2}
    events, _, codes = producers.request_attempt_events([{'pid': 9, 'start_ticks': None, 'events': lifecycle()}])
    assert events == [] and codes == ['ATTEMPT_PROCESS_START_UNAVAILABLE']
    speculative = [r if r['point'] != 'ScheduleBatch.prepare_for_decode' else {**r, 'fields': {**r['fields'], 'speculative': 'EAGLE'}}
                   for r in lifecycle()]
    events, _, _ = producers.request_attempt_events([{'pid': 81, 'start_ticks': 2000, 'events': speculative}])
    assert not any(e['stage'] == 'decode' for e in events)
    # 반환 뒤 원 함수가 바뀐 행은 쓰지 않는다. Scheduler 반환 행이 없으면 rank도 확인할 수 없어 프로세스 전체를 쓰지 않는다.
    replaced = [{**r, 'entry_qualified_after': False} for r in lifecycle()]
    events, bindings, codes = producers.request_attempt_events([{'pid': 81, 'start_ticks': 2000, 'events': replaced}])
    assert events == [] and bindings == [] and codes == ['SGLANG_ATTEMPT_RANK_UNOBSERVED']


def test_same_contract_as_vllm_for_the_same_request_story(monkeypatch):
    """두 엔진의 같은 요청 수명(접수→배정→KV→GPU 완료→종료→반환)이 같은 계약 사건 집합이 된다."""
    monkeypatch.setattr(contract, 'SUPPORTED_PRODUCERS', {})
    def vrow(ns, point, phase, **fields):
        return {'schema': vllm_attempt.SCHEMA, 'point': point, 'phase': phase, 'entry_qualified_before': True,
                'entry_qualified_after': True, 'operation_finished_ns': ns, 'fields': fields}
    vllm_rows = [vrow(1_000_000, 'Scheduler.add_request', 'RETURN', request_sha256=R1),
                 vrow(1_900_000, 'KVCacheManager.allocate_slots', 'RETURN', request_sha256=R1, allocated=True, new_blocks=1, num_new_tokens=8),
                 vrow(2_000_000, 'Scheduler.schedule', 'RETURN', budget_tokens=16384, scheduled=[{'request_sha256': R1, 'tokens': 8}]),
                 vrow(3_000_000, 'Scheduler.update_from_output', 'RETURN', output_request_sha256=[R1]),
                 vrow(5_000_000, 'Scheduler._free_request', 'CALL', request_sha256=R1, status='FINISHED_LENGTH_CAPPED'),
                 vrow(5_100_000, 'KVCacheManager.free', 'RETURN', request_sha256=R1)]
    sglang_rows = [r for r in lifecycle() if r['point'] != 'ScheduleBatch.prepare_for_decode'
                   and r['point'] != 'SchedulerBatchResultProcessor.process_batch_result_decode']
    vllm_record, vllm_result = vllm_producers.request_attempt_record([{'pid': 74, 'start_ticks': 1000, 'events': vllm_rows}], pod=POD, **SCOPE)
    sglang_record, sglang_result = producers.request_attempt_record([{'pid': 81, 'start_ticks': 2000, 'events': sglang_rows}], pod=POD, **SCOPE)
    story = lambda record: [(e['event'], e['attempt'], e['cost']) for e in record['events']]
    assert story(vllm_record) == story(sglang_record)
    assert vllm_result['gaps'] == sglang_result['gaps'] == ['GPU_INPUT_PRODUCER_UNSUPPORTED']
    assert vllm_result['checks'] == sglang_result['checks'] == ['LIF-03', 'LIF-10', 'LIF-12']
    # 차이는 엔진 단위에서만: vLLM은 KV 블록 수를 내고 SGLang은 비운다.
    assert [e['kv_blocks'] for e in vllm_record['events'] if e['event'] == 'kv_owned'] == [1]
    assert [e['kv_blocks'] for e in sglang_record['events'] if e['event'] == 'kv_owned'] == [None]


def test_producer_identity_is_its_own_and_does_not_move_the_registered_vllm_producer():
    first = producers.attempt_producer()
    assert first['name'] == 'guard-engine-callback-sglang-request-attempt' and first == producers.attempt_producer()
    assert first['source_sha256'] != vllm_producers.attempt_producer()['source_sha256']
    registered = contract.SUPPORTED_PRODUCERS[('guard-engine-callback-request-attempt', '1')]
    assert vllm_producers.attempt_producer()['source_sha256'] == registered
    assert (first['name'], first['version']) not in contract.SUPPORTED_PRODUCERS
