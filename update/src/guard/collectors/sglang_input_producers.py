"""#196 공통 입력 생산자의 SGLang 판(첫 후보: request-attempt). SGLang 관측을 `gpu_common_inputs` 계약 기록으로 만든다.

생산자는 엔진 안 관측(`adapters/sglang_attempt_callback.py`)과 이 변환을 합친 것이다. 계약과 소비자(LIF-03·10·12)는
vLLM 생산자와 같은 것을 쓴다. 값은 관측에서만 온다.
- 관측 지점 앞뒤로 원 코드가 그대로였던 행(entry_qualified_before·after)만 쓴다.
- scheduler는 TP rank마다 같은 결정을 한다. Scheduler 지점 행의 `tp_rank`가 0으로만 관측된 프로세스만 쓴다.
  rank를 못 읽었거나 0이 아닌 프로세스는 쓰지 않고 진단 코드로 남긴다.
- 세대 결합은 Kubernetes 소유 Pod 바인딩과 기록 파일의 프로세스 PID·시작 ticks다(vLLM 생산자와 같다).
- `source_ended`는 고른 요청마다 종료(finished/abort)와 KV 반환 행이 모두 있고 읽기가 잘리지 않았을 때만 참이다.

vLLM 생산자와 다르게 남기는 것: `kv_blocks`는 None(SGLang은 token slot 단위이고 page 수를 읽지 않는다),
`limit_enforced`는 내지 않는다(한도 집행이 retraction으로 나타나며 그 원인을 이 관측이 구분하지 않는다),
재대기(retraction 뒤)는 새 attempt의 `queued`로 남긴다.

지원 생산자 목록(`SUPPORTED_PRODUCERS`) 등록은 실제 SGLang 이미지·GPU 확인 뒤에 한다. 그 전까지 형식이 맞아도 complete가 아니다.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from guard.adapters import sglang_attempt_callback as attempt_callback
from . import gpu_common_inputs as contract

ATTEMPT_PRODUCER_NAME = 'guard-engine-callback-sglang-request-attempt'
ATTEMPT_PRODUCER_VERSION = '1'
_ABORT = {'FINISH_ABORT'}
_FENCE = frozenset(attempt_callback.TARGETS[attempt_callback.RESULT])
_SCHEDULER = frozenset(attempt_callback.TARGETS[attempt_callback.SCHEDULER])


def attempt_producer():
    """생산자 신원: 관측기, 감싸기·자격 확인을 하는 공통 기반, 이 변환의 소스 bytes 해시를 함께 묶는다.

    vLLM 생산자 신원은 공통 기반(`vllm_cache_callback.py`)을 묶지 않는다. 여기서는 기반이 바뀌어도 자동으로 미지원이
    되도록 함께 묶는다(등록된 vLLM 신원은 바꾸지 않는다).
    """
    digest = hashlib.sha256()
    for path in (Path(attempt_callback.__file__), Path(attempt_callback.cache.__file__), Path(__file__)):
        digest.update(path.name.encode() + b'\0' + path.read_bytes() + b'\0')
    return {'name': ATTEMPT_PRODUCER_NAME, 'version': ATTEMPT_PRODUCER_VERSION, 'source_sha256': digest.hexdigest()}


def _qualified(row):
    return (row.get('schema') == attempt_callback.SCHEMA and row.get('entry_qualified_before') is True
            and row.get('phase') in ('CALL', 'RETURN') and (row['phase'] == 'CALL' or row.get('entry_qualified_after') is True))


def _row(seq, event, binding, request, attempt, at_ms, **values):
    base = {'stage': None, 'cost': None, 'kv_blocks': None, 'gpu_bytes': None, 'retry_cause': None,
            'next_attempt': None, 'consumed_by_attempt': None}
    return {'seq': seq, 'event': event, 'binding': binding, 'request_sha256': request, 'attempt': attempt, 'at_ms': at_ms,
            **base, **values}


def _process_rank(process, codes):
    """Scheduler 지점 행에서 관측한 tp_rank. 하나의 값으로만 관측돼야 그 프로세스의 rank로 본다."""
    ranks = {(r.get('fields') or {}).get('tp_rank') for r in process['events'] if _qualified(r) and r.get('point') in _SCHEDULER}
    if ranks == {0}:
        return 0
    if any(_qualified(r) for r in process['events']):
        codes.add('SGLANG_ATTEMPT_RANK_UNOBSERVED' if not ranks or None in ranks or len(ranks) > 1
                  else 'SGLANG_ATTEMPT_NONZERO_RANK_IGNORED')
    return None


def request_attempt_events(processes, *, requests=None):
    """프로세스별 SGLang attempt 콜백 행 → 계약 행. requests가 있으면 그 요청 지문만 남긴다."""
    events, bindings, codes = [], [], set()
    rows = []
    for process in processes:
        for row in process['events']:
            if row.get('phase') == 'GAP':
                codes.add(row.get('code') if type(row.get('code')) is str else 'ATTEMPT_PRODUCER_GAP')
        if process['start_ticks'] is None:
            if any(_qualified(r) for r in process['events']):
                codes.add('ATTEMPT_PROCESS_START_UNAVAILABLE')
            continue
        if _process_rank(process, codes) is None:
            continue
        index = None
        for row in process['events']:
            if not _qualified(row):
                continue
            if index is None:
                index = len(bindings); bindings.append({'pid': process['pid'], 'start_ticks': process['start_ticks'], 'rank': 0})
            rows.append((row.get('operation_finished_ns') or 0, len(rows), index, row))
    if not rows:
        return [], bindings, sorted(codes)
    origin = min(r[0] for r in rows)
    attempts = {}; started = set()
    def keep(request):
        return request is not None and (requests is None or request in requests)
    for finished_ns, _, binding, row in sorted(rows):
        at_ms = max(0, (finished_ns - origin) // 1_000_000)
        fields = row.get('fields') or {}; point = row['point']; phase = row['phase']
        request = fields.get('request_sha256')
        def add(event, req, **values):
            if keep(req):
                events.append(_row(len(events), event, binding, req, attempts.setdefault(req, 1), at_ms, **values))
        def scheduled(req, stage, tokens, budget=None):
            if not keep(req):
                return
            key = (req, attempts.setdefault(req, 1)); first = key not in started; started.add(key)
            if first and type(budget) is int:
                add('budget', req, cost=budget)
            add('dequeued' if first else 'stage', req, stage=stage, cost=tokens, consumed_by_attempt=attempts[req])
        if point == 'Scheduler._add_request_to_queue' and phase == 'RETURN':
            if fields.get('is_retracted') is True:
                if fields.get('queued') is True:
                    add('queued', request)
            elif fields.get('is_retracted') is False:
                add('admitted', request)
                add('queued' if fields.get('queued') is True else 'abort', request)
        elif point == 'Scheduler.get_new_batch_prefill' and phase == 'RETURN':
            for item in fields.get('scheduled') or []:
                scheduled(item.get('request_sha256'), 'prefill', item.get('tokens'), fields.get('budget_tokens'))
        elif point == 'ScheduleBatch.prepare_for_extend' and phase == 'RETURN':
            for item in fields.get('owned') or []:
                req = item.get('request_sha256')
                add('kv_owned', req, consumed_by_attempt=attempts.get(req, 1))
        elif point == 'ScheduleBatch.prepare_for_decode' and phase == 'RETURN':
            if fields.get('speculative') in (None, 'NONE'):
                for req in fields.get('owned_request_sha256') or []:
                    scheduled(req, 'decode', None)
                    add('kv_owned', req, consumed_by_attempt=attempts.get(req, 1))
        elif point == 'ScheduleBatch.retract_decode' and phase == 'RETURN':
            for req in fields.get('retracted_request_sha256') or []:
                if keep(req):
                    current = attempts.setdefault(req, 1)
                    add('retry', req, retry_cause='preempted', next_attempt=current + 1)
                    attempts[req] = current + 1
        elif point in _FENCE and phase == 'RETURN':
            for req in fields.get('output_request_sha256') or []:
                add('gpu_fence', req)
        elif point == 'ReqToTokenPool.free' and phase == 'CALL':
            # finished_reason가 없으면 retraction의 KV 반환이다(종료가 아니다). 종료 행 없이 kv_released만 남는다.
            finish = fields.get('finish')
            if finish is not None:
                add('abort' if finish in _ABORT else 'finished', request)
        elif point == 'ReqToTokenPool.free' and phase == 'RETURN':
            add('kv_released', request)
    return events, bindings, sorted(codes)


def request_attempt_record(processes, *, pod, environment_ref, target_sha256, prepared_sha256, session, truncated=False, requests=None):
    """계약 봉투를 만들고 계약 검증까지 거친 결과를 함께 돌려준다."""
    events, processes_used, codes = request_attempt_events(processes, requests=requests)
    if truncated:
        codes = sorted(set(codes) | {'ATTEMPT_READ_TRUNCATED'})
    bindings = [{'pod_uid': pod['pod_uid'], 'container_id': pod['container_id'].removeprefix('containerd://')[:128],
                 'restart_count': pod['restart_count'], 'worker_pid': p['pid'], 'start_ticks': p['start_ticks'], 'rank': p['rank']}
                for p in processes_used]
    selected = {e['request_sha256'] for e in events}
    closed = bool(selected) and all({'kv_released'} <= {e['event'] for e in events if e['request_sha256'] == r}
                                    and any(e['event'] in ('finished', 'abort') for e in events if e['request_sha256'] == r)
                                    for r in selected)
    record = {'schema': contract.SCHEMA, 'kind': 'request-attempt', 'producer': attempt_producer(),
              'environment_ref': environment_ref, 'target_sha256': target_sha256, 'prepared_sha256': prepared_sha256,
              'session': session, 'bindings': bindings or [], 'events': events,
              'completeness': {'source_ended': closed and not truncated, 'dropped': 0,
                               'diagnostic_codes': [c for c in codes if contract._ID.fullmatch(c)]}}
    return record, contract.validate(record, kind='request-attempt', environment_ref=environment_ref,
                                     target_sha256=target_sha256, prepared_sha256=prepared_sha256, session=session)
