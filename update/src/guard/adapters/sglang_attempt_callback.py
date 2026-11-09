"""#196 request-attempt 생산자의 SGLang 쪽 관측(첫 SGLang 생산자 후보).

SGLang v0.5.22 scheduler 프로세스(TP rank마다 하나)의 함수를 원 소스 해시로 고정해 감싼다. vLLM 관측
(`vllm_attempt_callback.py`)과 같은 공통 계약 사건을 내도록 지점을 골랐다. 대응은 다음과 같다.

| 계약 사건 | vLLM 0.31.0 지점 | SGLang v0.5.22 지점 |
| --- | --- | --- |
| admitted·queued | `Scheduler.add_request` | `Scheduler._add_request_to_queue`(재대기가 아닌 호출, RETURN 때 대기열 끝이 그 요청) |
| budget·dequeued·stage(prefill) | `Scheduler.schedule` | `Scheduler.get_new_batch_prefill`(배치 요청과 `extend_end - prefix_len`) |
| stage(decode)·kv_owned | `KVCacheManager.allocate_slots` | `ScheduleBatch.prepare_for_extend`·`ScheduleBatch.prepare_for_decode` |
| retry(preempted) | `Scheduler._preempt_request` | `ScheduleBatch.retract_decode`(반환 첫 원소) |
| gpu_fence | `Scheduler.update_from_output` | `SchedulerBatchResultProcessor.process_batch_result_prefill/decode`(시작에서 `copy_done.synchronize()`) |
| finished·abort·kv_released | `Scheduler._free_request`·`KVCacheManager.free` | `ReqToTokenPool.free`(CALL의 `finished_reason` 종류, RETURN이 반환) |

vLLM과 다른 점(생산자 변환에서 보존한다):
- KV 단위가 블록이 아니라 token slot/page다. 이 관측은 page 수를 읽지 않으므로 `kv_blocks`를 채우지 않는다.
- 한도 집행이 할당 실패(None)가 아니라 decode 메모리 검사 뒤 retraction으로 나타난다. `limit_enforced`는 내지 않는다.
- 대기열에서 KV 없이 취소된 요청은 `ReqToTokenPool.free`를 지나지 않아 종료 행이 없다(그 요청은 미완료로 남는다).
- 분리 서빙(disaggregation PREFILL/DECODE)과 speculative decode는 지원하지 않고 진단만 남긴다.
- scheduler가 TP rank마다 돌므로 Scheduler 지점 행에 `tp_rank`를 남긴다. 생산자는 rank 0 프로세스만 쓴다.

속성(property)을 실행하지 않는다(`extend_len`은 property라 원시 필드 두 개로 계산한다). 요청 ID는 session 키 HMAC
지문으로만 남기고 프롬프트·토큰·출력은 읽지 않는다. GPU 메모리 bytes는 읽지 않는다. 이 관측은 생산자 인증이 아니다.

소스 고정값은 SGLang 저장소 태그 v0.5.22(commit baa9befa381511cd4d56f83980951e5a45fffc6d)의 파일 bytes다.
`lmsysorg/sglang:v0.5.22` 이미지의 설치 파일과는 아직 대조하지 않았다. 다르면 감싸지 않고 진단만 남는다.
"""
from __future__ import annotations

from . import vllm_cache_callback as cache

SCHEDULER = 'sglang.srt.managers.scheduler'
BATCH = 'sglang.srt.managers.schedule_batch'
RESULT = 'sglang.srt.managers.scheduler_components.batch_result_processor'
POOL = 'sglang.srt.mem_cache.memory_pool'
TARGETS = {
    SCHEDULER: ('Scheduler._add_request_to_queue', 'Scheduler.get_new_batch_prefill'),
    BATCH: ('ScheduleBatch.prepare_for_extend', 'ScheduleBatch.prepare_for_decode', 'ScheduleBatch.retract_decode'),
    RESULT: ('SchedulerBatchResultProcessor.process_batch_result_prefill',
             'SchedulerBatchResultProcessor.process_batch_result_decode'),
    POOL: ('ReqToTokenPool.free',),
}
# SGLang v0.5.22 태그 소스 bytes의 SHA-256과 정확한 크기. 128 KiB를 넘는 파일은 크기를 함께 고정한다.
SOURCE_SHA = {
    SCHEDULER: 'ab23556739fc4a1a089da5d33f8cb925c14b7c68ae564294b5ed13d96b427c36',
    BATCH: 'c382bf0066d70e19b4b9e38c92ff0029d39996238f8f0685f4c1dadbfa4e8a96',
    RESULT: 'bf45be863809db610712b68679a69ba9f9c011e63753f4f2244e3ca824ab1432',
    POOL: '8251fab74646427510d9dc2a358668816c26c35d928c6817bf31fd6d7c8ed92c',
}
SOURCE_BYTES = {SOURCE_SHA[SCHEDULER]: 271239, SOURCE_SHA[BATCH]: 169255, SOURCE_SHA[POOL]: 253454}
SCHEMA = 'guard-sglang-attempt-callback/1'
MAX_BATCH = 256
_SCHEDULER_POINTS = frozenset(TARGETS[SCHEDULER])
_FENCE_POINTS = frozenset(TARGETS[RESULT])


def _name(value):
    """Enum 멤버 이름. 64자를 넘거나 문자열이 아니면 None."""
    name = getattr(value, 'name', None)
    return name if type(name) is str and len(name) <= 64 else None


def _finish_kind(value):
    """`finished_reason` 객체의 클래스 이름만 읽는다(메시지·일치 문자열은 읽지 않는다)."""
    if value is None:
        return None
    name = type(value).__name__
    return name if len(name) <= 64 else None


def _extend_tokens(request):
    fields = cache.base.attrs(request)
    end, prefix = cache._uint(fields.get('extend_end')), cache._uint(fields.get('prefix_len'))
    return end - prefix if end is not None and prefix is not None and end >= prefix else None


class SGLangAttemptObserver(cache.CacheCallbackObserver):
    targets = TARGETS
    sources = SOURCE_SHA
    source_bytes = SOURCE_BYTES
    schema = SCHEMA
    profile = 'source-bound-sglang-attempt-callback-candidate-v1'

    def _rid(self, request):
        return self.fingerprint(cache.base.attrs(request).get('rid'))

    def _reqs(self, batch):
        values = cache.base.attrs(batch).get('reqs')
        if type(values) is not list or len(values) > MAX_BATCH:
            self.gaps.add('SGLANG_ATTEMPT_BATCH_SHAPE_UNAVAILABLE'); return None
        return values

    def _ids(self, batch):
        values = self._reqs(batch)
        return None if values is None else [self._rid(r) for r in values]

    def _snapshot(self, point, args, kwargs, result=None, returned=False):
        receiver = args[0] if args else None
        fields = cache.base.attrs(receiver)
        row = {}
        if point in _SCHEDULER_POINTS:
            row['tp_rank'] = cache._uint(fields.get('tp_rank'))
            mode = _name(fields.get('disaggregation_mode'))
            row['disaggregation_mode'] = mode
            if mode != 'NULL':
                self.gaps.add('SGLANG_ATTEMPT_DISAGGREGATION_UNSUPPORTED')
        if point == 'Scheduler._add_request_to_queue':
            request = args[1] if len(args) > 1 else kwargs.get('req')
            retracted = args[2] if len(args) > 2 else kwargs.get('is_retracted', False)
            row.update(request_sha256=self._rid(request), is_retracted=retracted if type(retracted) is bool else None)
            if returned:
                queue = fields.get('waiting_queue')
                row['queued'] = bool(type(queue) is list and queue and queue[-1] is request)
            return row
        if point == 'Scheduler.get_new_batch_prefill':
            row['budget_tokens'] = cache._uint(fields.get('max_prefill_tokens'))
            if returned:
                batch = cache.base.attrs(result).get('batch_to_run')
                if batch is None:
                    row['scheduled'] = []
                else:
                    reqs = self._reqs(batch)
                    row['scheduled'] = None if reqs is None else [
                        {'request_sha256': self._rid(r), 'tokens': _extend_tokens(r)} for r in reqs]
            return row
        if point == 'ScheduleBatch.prepare_for_extend':
            if returned:
                reqs = self._reqs(receiver)
                row['owned'] = None if reqs is None else [
                    {'request_sha256': self._rid(r), 'tokens': _extend_tokens(r)} for r in reqs]
            return row
        if point == 'ScheduleBatch.prepare_for_decode':
            speculative = _name(fields.get('spec_algorithm'))
            row['speculative'] = speculative
            if speculative not in (None, 'NONE'):
                self.gaps.add('SGLANG_ATTEMPT_SPECULATIVE_UNSUPPORTED')
            if returned:
                row['owned_request_sha256'] = self._ids(receiver)
            return row
        if point == 'ScheduleBatch.retract_decode':
            if returned:
                retracted = result[0] if type(result) is tuple and len(result) == 3 else None
                if type(retracted) is not list or len(retracted) > MAX_BATCH:
                    self.gaps.add('SGLANG_ATTEMPT_RETRACT_SHAPE_UNAVAILABLE'); row['retracted_request_sha256'] = None
                else:
                    row['retracted_request_sha256'] = [self._rid(r) for r in retracted]
            return row
        if point in _FENCE_POINTS:
            if returned:
                batch = args[1] if len(args) > 1 else kwargs.get('batch')
                row['output_request_sha256'] = self._ids(batch)
            return row
        # ReqToTokenPool.free(self, req)
        request = args[1] if len(args) > 1 else kwargs.get('req')
        row.update(request_sha256=self._rid(request), finish=_finish_kind(cache.base.attrs(request).get('finished_reason')))
        return row
