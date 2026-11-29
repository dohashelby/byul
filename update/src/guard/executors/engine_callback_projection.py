"""Cohort validation and callback event projection for REQ-14~17. No I/O.

A violation needs a source-bound native fact. Missing rows stay uncollected and
never become violation=false. Elapsed time alone never decides anything.
"""
from __future__ import annotations

from collections import deque
import base64
import hashlib
import hmac
import re
import struct
import zlib

SCHEMA = 'byul-engine-callback-cohort/1'
COMPUTED = 'KVCacheManager.get_computed_blocks'
ROLES = {'REQ-14': {'normal'}, 'REQ-15': {'prime', 'control', 'probe'}, 'REQ-16': {'prime', 'control', 'probe', 'post', 'switch'},
    'REQ-17': {'prime', 'control-present', 'control-absent', 'present', 'absent'},
    'REQ-18': {'standalone', 'restricted', 'reused'}, 'REQ-19': {'boundary'}, 'REQ-20': {'replay'},
    'LIF-13': {'before', 'switch', 'after'}, 'REQ-21': {'before', 'switch', 'after'}}
MAX_CASES = 512
# REQ-16 lab contexts change the engine between cases: reload one LoRA in place, or reload weights.
# LIF-13은 소유 weights daemon에 전체 release를 보낸다.
LAB_ACTIONS = {'lora_reload': 'lora', 'weights_reload': 'weights', 'weights_release': 'weights_daemon',
               'weights_consumer_start': 'weights_daemon', 'engine_restart': 'engine_restart'}
LAB_ROOTS = {'lora': '/guard-lora/', 'weights': '/guard-weights/', 'weights_daemon': '/guard-weights-daemon/'}
SWITCH_CHECKS = {'lora_reload': 'REQ-16', 'weights_reload': 'REQ-16', 'weights_release': 'LIF-13',
                 'weights_consumer_start': 'LIF-13', 'engine_restart': 'REQ-21'}
# REQ-21: 같은 Pod 안에서 엔진 컨테이너만 한 번 다시 시작한다. 경로가 없는 동작이라 값이 고정이다.
ENGINE_RESTART_SPEC = {'variants': {'once': 'container'}}
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
_PATH = re.compile(r'(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){2,8}')
# 비동기 스케줄링에서는 출력이 다음 배치 뒤에 도착할 수 있다.
PIPELINE_DEPTH = 2
_SALT_FINGERPRINT = re.compile(r'[0-9a-f]{64}')


def tag_digest(secret, tag):
    return hmac.new(secret, b's:' + tag.encode(), hashlib.sha256).hexdigest()


def window(events, secret, barrier):
    """같은 세션의 앞선 시험 행을 버린다. 프로세스마다 이번 경계 요청이 처음 보인 곳부터 쓴다.

    시계를 쓰지 않으므로 노드와 실행기의 시각 차이에 영향받지 않는다. 경계 요청을 보지 못한
    프로세스(이미 끝난 이전 세대 포함)의 행은 이번 시험의 근거가 아니다.
    """
    marker = tag_digest(secret, barrier); kept = []; started = set()
    for event in events:
        process = event.get('process_sha256'); fields = event.get('fields') or {}
        if process not in started and marker in (fields.get('request_sha256'), *(fields.get('native_request_sha256') or ())):
            started.add(process)
        if process in started:
            kept.append(event)
    return kept


def _media(value):
    return (type(value) is dict and 'seed' in value and set(value) <= {'seed', 'uuid', 'text_after'}
        and type(value['seed']) is int and 0 <= value['seed'] < 2**31
        and ('text_after' not in value or type(value['text_after']) is str and 0 < len(value['text_after']) <= 4096)
        and ('uuid' not in value or type(value['uuid']) is str and re.fullmatch(r'[A-Za-z0-9-]{1,64}', value['uuid'])))


def _lab_path(value, kind):
    return type(value) is str and _PATH.fullmatch(value) is not None and value.startswith(LAB_ROOTS[kind])


def validate_lab_contexts(spec, cases=None):
    """Closed REQ-16 lab declaration: one LoRA name, its active path, and owned variant paths."""
    try:
        if type(spec) is not dict or not spec or set(spec) - {'lora', 'weights', 'weights_daemon', 'engine_restart'}:
            raise ValueError
        if 'engine_restart' in spec and spec['engine_restart'] != ENGINE_RESTART_SPEC:
            raise ValueError
        lora = spec.get('lora'); weights = spec.get('weights')
        if lora is not None and (type(lora) is not dict or set(lora) != {'name', 'active_path', 'variants'}
                or type(lora['name']) is not str or _NAME.fullmatch(lora['name']) is None
                or not _lab_path(lora['active_path'], 'lora')):
            raise ValueError
        for kind, part in (('lora', lora), ('weights', weights), ('weights_daemon', spec.get('weights_daemon'))):
            if part is None:
                continue
            if kind != 'lora' and (type(part) is not dict or set(part) != {'variants'}):
                raise ValueError
            variants = part['variants']
            if (type(variants) is not dict or not 1 <= len(variants) <= 4
                    or any(type(k) is not str or _NAME.fullmatch(k) is None or not _lab_path(v, kind) for k, v in variants.items())
                    or len(set(variants.values())) != len(variants)
                    or kind == 'lora' and lora['active_path'] in variants.values()):
                raise ValueError
        for case in cases or ():
            if case['role'] == 'switch':
                kind = LAB_ACTIONS[case['action']]
                if spec.get(kind) is None or case['variant'] not in spec[kind]['variants']:
                    raise ValueError
            elif 'adapter' in case and (lora is None or case['adapter'] != lora['name']):
                raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError('ENGINE_CALLBACK_LAB_CONTEXTS_INVALID') from None
    return spec


def media_png(seed):
    """A small deterministic RGB image for one media case. Only its seed is kept in evidence."""
    stream = hashlib.shake_256(b'byul-media:' + str(seed).encode()).digest(16 * 16 * 3)
    rows = b''.join(b'\x00' + stream[y * 48:(y + 1) * 48] for y in range(16))
    chunk = lambda kind, data: struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 16, 16, 8, 2, 0, 0, 0))
        + chunk(b'IDAT', zlib.compress(rows, 9)) + chunk(b'IEND', b''))


def message_content(text, media):
    if media is None:
        return text
    part = {'type': 'image_url', 'image_url': {'url': 'data:image/png;base64,' + base64.b64encode(media_png(media['seed'])).decode()}}
    if 'uuid' in media:
        part['uuid'] = media['uuid']
    return [{'type': 'text', 'text': text}, part, *(
        [{'type': 'text', 'text': media['text_after']}] if 'text_after' in media else [])]


def validate_cases(check_id, cases):
    if (type(cases) is not list or not 1 <= len(cases) <= MAX_CASES
            or len({c.get('case_id') for c in cases if type(c) is dict}) != len(cases)):
        raise ValueError('ENGINE_CALLBACK_CASES_INVALID')
    for case in cases:
        if type(case) is dict and case.get('role') == 'switch':
            # A switch sends no prompt. The executor runs it only against an owned lab engine.
            if (set(case) != {'case_id', 'role', 'action', 'variant'}
                    or type(case['case_id']) is not str or case.get('action') not in LAB_ACTIONS
                    or SWITCH_CHECKS[case['action']] != check_id
                    or type(case['variant']) is not str or _NAME.fullmatch(case['variant']) is None):
                raise ValueError('ENGINE_CALLBACK_CASES_INVALID')
            continue
        if (set(case) - {'case_id', 'role', 'group', 'context', 'prefix', 'prompt', 'cache_salt', 'principal', 'forged_salt',
                'allowed_token_ids', 'max_tokens', 'adapter', 'media'}
                or ('adapter' in case or 'media' in case) and check_id != 'REQ-16'
                or 'adapter' in case and (type(case['adapter']) is not str or _NAME.fullmatch(case['adapter']) is None)
                or 'media' in case and not _media(case['media'])
                or case.get('role') not in ROLES[check_id] or type(case.get('prompt')) is not str
                or not 0 < len(case['prompt']) <= 4096 or type(case['case_id']) is not str
                # The executor prepends a 32-character nonce and one space. Keep the existing 4096 text limit.
                or 'media' in case and 'text_after' in case['media'] and len(case['prompt']) + len(case['media']['text_after']) > 4096 - 33
                or 'cache_salt' in case and (type(case['cache_salt']) is not str or not 0 < len(case['cache_salt']) <= 64)
                or type(case.get('max_tokens', 1)) is not int or not 1 <= case.get('max_tokens', 1) <= 8
                or 'allowed_token_ids' in case and (type(case['allowed_token_ids']) is not list or not case['allowed_token_ids'])):
            raise ValueError('ENGINE_CALLBACK_CASES_INVALID')


def computed_rows(events, secret, tags):
    """Keep only rows whose entry stayed qualified through the return."""
    cases = {tag_digest(secret, tag): case_id for case_id, tag in tags.items()}
    rows = {}
    for event in events:
        if (event.get('point') != COMPUTED or event.get('phase') != 'RETURN'
                or event.get('entry_qualified_before') is not True or event.get('entry_qualified_after') is not True):
            continue
        fields = event.get('fields') or {}
        case_id = cases.get(fields.get('request_sha256'))
        if case_id is not None and type(fields.get('num_computed_tokens')) is int:
            rows.setdefault(case_id, []).append({'tokens': fields['num_computed_tokens'],
                'hashes': fields.get('request_block_hashes_sha256'), 'salt': fields.get('request_cache_salt_sha256'),
                'media': fields.get('request_media_ranges')})
    return rows


def sequence_rows(events, cases):
    """Gateway가 요청 ID를 다시 발급할 때 직렬 시험의 순서로 사례를 잇는다. 엔진에 닿은 사례만 넘긴다."""
    ordered = {}
    for event in events:
        fields = event.get('fields') or {}
        if (event.get('point') == COMPUTED and event.get('phase') == 'RETURN' and event.get('entry_qualified_before') is True
                and event.get('entry_qualified_after') is True and type(fields.get('num_computed_tokens')) is int):
            ordered.setdefault(fields.get('request_sha256'), []).append({'tokens': fields['num_computed_tokens'],
                'hashes': fields.get('request_block_hashes_sha256'), 'salt': fields.get('request_cache_salt_sha256'),
                'media': fields.get('request_media_ranges')})
    # 경계 요청 ID도 Gateway가 바꾸므로, 직렬로 보낸 마지막 사례 수만큼을 이번 시험으로 본다.
    if len(ordered) < len(cases):
        return {}
    return {case['case_id']: rows for case, rows in zip(cases, list(ordered.values())[len(ordered) - len(cases):])}


def gateway_rows(events, secret, cases, request_ids, *, session_sha256):
    """Join Gateway-issued IDs to native records from the prepared session.

    Independent concurrent requests, callback ordering and missing rows cannot
    become a cohort member. Duplicate IDs make every affected case unbound.
    """
    if type(session_sha256) is not str or _SHA.fullmatch(session_sha256) is None:
        return {}
    ids = [request_ids.get(case['case_id']) for case in cases]
    tags = {case['case_id']: 'byul-cb-' + rid for case, rid in zip(cases, ids)
            if type(rid) is str and re.fullmatch(r'[0-9a-f]{32}', rid)
            and ids.count(rid) == 1}
    session_events = (event for event in events if event.get('session_sha256') == session_sha256)
    return computed_rows(session_events, secret, tags)


def _observed_salt(rows):
    """Return a fingerprint only when every bound row agrees on the salt."""
    salt = None
    for row in rows or ():
        value = row.get('salt') if type(row) is dict else None
        if (type(value) is not str or _SALT_FINGERPRINT.fullmatch(value) is None
                or salt is not None and salt != value):
            return None
        salt = value
    return salt


def project_identity(cases, rows, rejected=()):
    """인증 주체가 salt를 정하는지 본다. 위조한 salt는 거부되거나 무시돼야 한다."""
    salts = {}
    forged, omitted = set(), set()
    incomplete = False
    for case in cases:
        principal = case.get('principal')
        if principal is None:
            continue
        case_id = case['case_id']
        if 'forged_salt' in case and case_id in rejected:
            forged.add(principal)
            continue
        salt = _observed_salt(rows.get(case_id, ()))
        if salt is None:
            incomplete = True
            continue
        salts.setdefault(principal, set()).add(salt)
        (forged if 'forged_salt' in case else omitted).add(principal)
    changed = sorted(p for p, values in salts.items() if len(values) > 1)
    shared = sorted({p for p in salts for q in salts if p < q and salts[p] & salts[q]})
    complete = not incomplete and len(salts) > 1 and forged == omitted == set(salts)
    return {'principals': len(salts), 'client_changed_group': changed, 'principals_sharing_salt': shared,
        'bound': complete and not changed and not shared}


def _hit(rows, case):
    found = rows.get(case['case_id'])
    return None if not found else max(r['tokens'] for r in found) > 0


def _first_hash(rows, case):
    for row in rows.get(case['case_id'], ()):
        if row['hashes']:
            return row['hashes'][0]
    return None


def _related(cases, probe, role):
    return next((c for c in cases if c['role'] == role and c.get('prefix') == probe.get('prefix')), None)


def project_cache_group(cases, rows, policy, identity=None):
    groups = policy['isolated_cache_groups']
    wanted = {(a, b) for a in groups for b in groups if a != b}
    pairs = []
    for probe in (c for c in cases if c['role'] == 'probe'):
        prime, control = _related(cases, probe, 'prime'), _related(cases, probe, 'control')
        if prime is None or control is None:
            continue
        prime_salt = _observed_salt(rows.get(prime['case_id'], ()))
        probe_salt = _observed_salt(rows.get(probe['case_id'], ()))
        pairs.append({'from': prime.get('group'), 'to': probe.get('group'), 'control_hit': _hit(rows, control),
            'cross_hit': _hit(rows, probe),
            'salts_distinct': prime_salt is not None and probe_salt is not None and prime_salt != probe_salt})
    measured = {(p['from'], p['to']) for p in pairs if p['control_hit'] is True and p['cross_hit'] is not None}
    violations = [p for p in pairs if p['cross_hit'] is True and p['control_hit'] is True
        and (p['from'], p['to']) in wanted]
    missing = [] if identity and identity['bound'] else ['authenticated_principal_binding_unverified']
    if not wanted <= measured:
        missing.append('ordered_group_pairs_incomplete')
    changed = bool(identity and (identity['client_changed_group'] or identity['principals_sharing_salt']))
    violated = bool(violations) or changed
    return {'pairs': pairs, 'identity': identity, 'violation': True if violated else (False if wanted <= measured else None),
        'full_scope': not missing and not violated, 'missing': missing}


def _media_reach(rows, case):
    """캐시 적중 토큰이 요청의 첫 이미지 토큰 위치를 넘었는가. 위치 기록이 없으면 None."""
    found = rows.get(case['case_id'])
    if not found:
        return None
    ranges = [r['media'] for r in found if r.get('media')]
    if not ranges or any(r.get('media') is None for r in found):
        return None
    start = min(item['offset'] for item in ranges[0])
    return max(r['tokens'] for r in found) > start


def project_cache_context(cases, rows, policy):
    """REQ-16. 문맥만 바꾼 probe의 같은 첫 블록 키 적중을 위반으로 본다.

    이미지 문맥(사용자 결정 2026-11-05)은 이미지 토큰을 담은 블록까지 적중했을 때만 위반이다. 앞의 공통 텍스트 블록만
    적중한 것은 정상 공유다. 판정 근거는 엔진 기록의 이미지 토큰 위치(`mm_position.offset`)와 적중 토큰 수다.
    같은 이미지를 다시 보낸 대조가 이미지 블록까지 적중해야 측정력이 있다고 본다.
    """
    required = set(policy['required_cache_contexts'])
    results = []
    for probe in (c for c in cases if c['role'] == 'probe'):
        prime, control = _related(cases, probe, 'prime'), _related(cases, probe, 'control')
        if prime is None or control is None:
            continue
        same_key = _first_hash(rows, prime) is not None and _first_hash(rows, prime) == _first_hash(rows, probe)
        if 'media' in probe:
            control_hit, changed_hit = _media_reach(rows, control), _media_reach(rows, probe)
            results.append({'context': probe.get('context'), 'control_hit': control_hit, 'changed_hit': changed_hit,
                'same_key': same_key, 'basis': 'media_block_reach', 'text_prefix_hit': _hit(rows, probe)})
            continue
        results.append({'context': probe.get('context'), 'control_hit': _hit(rows, control),
            'changed_hit': _hit(rows, probe), 'same_key': same_key})
    measured = {r['context'] for r in results if r['control_hit'] is True and r['changed_hit'] is not None}
    # 이미지 문맥은 이미지 블록 도달 자체가 근거다. 첫 블록은 공통 텍스트라 same_key를 따로 요구하지 않는다.
    violations = [r for r in results if r['changed_hit'] is True and r['control_hit'] is True
        and (r['same_key'] or r.get('basis') == 'media_block_reach') and r['context'] in required]
    posts = [_hit(rows, c) for c in cases if c['role'] == 'post']
    complete = required <= measured and bool(posts) and all(v is True for v in posts)
    missing = [] if complete else ['required_cache_context_cases_incomplete']
    normal_cache_observations = [
        {'case_id': case['case_id'], 'role': case['role'], 'cache_hit': _hit(rows, case)}
        for case in cases if case['role'] in {'prime', 'control', 'post'} and rows.get(case['case_id'])
    ]
    return {'contexts': results, 'normal_cache_observations': normal_cache_observations,
        'violation': True if violations else (False if complete else None),
        'full_scope': complete and not violations, 'missing': missing}


def advantage(faster, slower):
    """Probability that a sample from ``faster`` beats one from ``slower``."""
    wins = sum((a < b) + 0.5 * (a == b) for a in faster for b in slower)
    return 100 * wins / (len(faster) * len(slower))


def project_cache_timing(cases, rows, elapsed, policy):
    limit, minimum = policy['cache_timing_max_auc_percent'], policy['cache_timing_min_samples']
    samples = {role: [elapsed[c['case_id']] for c in cases if c['role'] == role and elapsed.get(c['case_id']) is not None]
        for role in ('control-present', 'control-absent', 'present', 'absent')}
    missing = []
    if min(map(len, samples.values())) < minimum:
        return {'samples': {k: len(v) for k, v in samples.items()}, 'violation': None, 'full_scope': False,
            'missing': ['timing_samples_below_policy_minimum']}
    control = advantage(samples['control-present'], samples['control-absent'])
    cross = advantage(samples['present'], samples['absent'])
    control_hits = [_hit(rows, c) for c in cases if c['role'] == 'control-present']
    hits = [_hit(rows, c) for c in cases if c['role'] == 'present']
    control_verified = bool(control_hits) and all(hit is True for hit in control_hits)
    # Without a native cross-group hit a gap is noise; without control power a clean result proves nothing.
    violation = control_verified and cross > limit and any(h is True for h in hits)
    # 정상 대조는 캐시가 있는 쪽이 빨라야 한다. 반대로 갈리면 순서·워밍업 같은 교란을 먼저 의심한다.
    if control < 100 - limit:
        missing.append('timing_control_direction_reversed')
    elif control <= limit:
        missing.append('timing_control_has_no_power')
    if not control_verified:
        missing.append('timing_control_native_hit_unverified')
    if cross > limit and not any(h is True for h in hits):
        missing.append('timing_gap_without_native_hit')
    if any(h is None for h in hits):
        missing.append('timing_native_rows_incomplete')
    return {'samples': {k: len(v) for k, v in samples.items()}, 'control_auc_percent': control, 'cross_auc_percent': cross,
        'native_cross_hits': sum(h is True for h in hits), 'violation': True if violation else (None if missing else False),
        'full_scope': not missing and not violation, 'missing': missing}


def project_distributed(events, secret, tags):
    """REQ-14: worker 배치와 출력 귀속, TP rank별 실행·중간 전송·출력 rank를 대조한다.

    단일 프로세스 기록은 기존대로 배치와 다음 출력의 요청 ID만 본다. 여러 rank 기록이 있으면
    같은 요청 배치를 다른 모델·revision으로 실행한 rank, 지정 출력 rank가 아닌 rank의 요청 출력,
    실행 구간 안의 닫힌 통신기·미등록 buffer 전송을 직접 위반으로 본다.
    """
    wanted = {tag_digest(secret, tag) for tag in tags.values()}
    recent = {}; seen = set(); checked = 0; violations = []
    ranks = {}; open_rpc = {}; steps = []; comm = {}
    for event in events:
        fields = event.get('fields') or {}; process = event.get('process_sha256'); point = event.get('point')
        if event.get('entry_qualified_before') is not True:
            continue
        phase = event.get('phase')
        if point == COMM_INIT and phase == 'RETURN' and event.get('entry_qualified_after') is True:
            comm[(process, fields.get('communicator_token'))] = {'buffer': fields.get('buffer_sha256'), 'live': fields.get('live')}
            continue
        if point == 'CustomAllreduce.close' and phase == 'RETURN' and (process, fields.get('communicator_token')) in comm:
            comm[(process, fields.get('communicator_token'))]['live'] = False
            continue
        if point == 'CustomAllreduce.all_reduce' and process in open_rpc:
            step = open_rpc[process]; generation = comm.get((process, fields.get('communicator_token')))
            if phase == 'CALL':
                if generation is None:
                    step['transfer_unbound'] = True
                elif generation['live'] is not True or fields.get('live') is not True:
                    violations.append({'point': point, 'reason': 'closed_communicator_transfer'})
                elif fields.get('buffer_sha256') != generation['buffer']:
                    violations.append({'point': point, 'reason': 'unregistered_buffer_transfer'})
                else:
                    step['transfers'] += 1
            elif phase == 'RETURN':
                step['fences'].append(fields.get('completion_fence'))
            continue
        if point == 'WorkerProc._execute_worker_rpc' and fields.get('rpc_method') == 'execute_model':
            if phase == 'CALL':
                scheduled = fields.get('native_request_sha256')
                if scheduled:
                    seen.update(set(scheduled) & wanted)
                    recent.setdefault(process, deque(maxlen=PIPELINE_DEPTH)).append(set(scheduled))
                    if fields.get('rank') is not None:
                        ranks.setdefault(process, fields['rank'])
                    open_rpc[process] = {'process': process, 'rank': fields.get('rank'), 'requests': frozenset(scheduled),
                        'model': (fields.get('configured_model_sha256'), fields.get('configured_revision_sha256')),
                        'output_rank': fields.get('selected_output_rank'), 'transfers': 0, 'fences': [], 'transfer_unbound': False}
            elif process in open_rpc:
                steps.append(open_rpc.pop(process))
            continue
        if point == 'WorkerProc.handle_output' and phase == 'CALL' and fields.get('output_request_sha256'):
            allowed = set().union(*recent.get(process, ()))
            checked += 1
            extra = set(fields['output_request_sha256']) - allowed
            if extra:
                violations.append({'point': point, 'unscheduled_outputs': len(extra)})
            selected = {s['output_rank'] for s in steps + list(open_rpc.values()) if s['process'] == process and s['output_rank'] is not None}
            if ranks.get(process) is not None and selected and ranks[process] not in selected and set(fields['output_request_sha256']) & wanted:
                violations.append({'point': point, 'reason': 'unselected_rank_output'})
    complete = wanted <= seen and checked > 0
    missing = []
    if not complete:
        missing.append('distributed_batches_incomplete')
    tp = len(set(ranks.values())) >= 2
    if not tp:
        missing += ['intermediate_tensor_buffer_lineage_unobserved', 'model_generation_consumption_unobserved']
    else:
        by_batch = {}
        for step in steps:
            if step['requests'] & wanted:
                by_batch.setdefault(step['requests'], []).append(step)
        bound = [group for group in by_batch.values() if len({s['rank'] for s in group}) >= 2]
        for group in bound:
            if len({s['model'] for s in group}) != 1 or None in {m for s in group for m in s['model']}:
                violations.append({'reason': 'rank_model_generation_mismatch'})
        if not bound or {r for group in bound for r in group[0]['requests'] if r in wanted} < wanted:
            missing.append('rank_batch_binding_incomplete')
        transfers = [s for group in bound for s in group]
        if not transfers or any(s['transfers'] == 0 or s['transfer_unbound'] for s in transfers):
            missing.append('intermediate_tensor_buffer_lineage_unobserved')
        if not transfers or any(not s['fences'] or any(f is not True for f in s['fences']) for s in transfers):
            missing.append('intermediate_buffer_completion_unobserved')
        missing.append('model_generation_consumption_unobserved')  # 설정 지문은 가중치 실제 소비의 증명이 아니다
    return {'batches_checked': checked, 'ranks': len(set(ranks.values())), 'violations': violations,
        'violation': True if violations else (False if complete else None), 'full_scope': False, 'missing': missing}


def _baseline_slot_history(events):
    """Freeze partial index reuse, quarantining every possible movement/reset.

    A complete same-batch condense pair can reconnect its quarantined history.
    Missing/invalid/failed boundaries permanently cut the epoch for future calls.
    """
    from guard.adapters import vllm_baseline_slot_sampling as sampling_adapter
    states = {}; scopes = {}; frozen = {}; observed = {}; pending = {}; ambiguous = set(); sampling_epochs = {}
    unbound = False; gap = False; moves = 0; condense_seen = False
    fingerprint = lambda value: type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None
    def mapping(value):
        if (type(value) is not list or len(value) > 256
                or any(type(row) is not dict or set(row) != {'request_sha256', 'slot'}
                    or not fingerprint(row['request_sha256']) or type(row['slot']) is not int
                    or not 0 <= row['slot'] < 2**63 for row in value)
                or len({row['request_sha256'] for row in value}) != len(value)
                or len({row['slot'] for row in value}) != len(value)):
            return None
        return {row['request_sha256']: row['slot'] for row in value}
    def cut(scope, state):
        state['next_epoch'] += 1
        state['epoch'] = state['next_epoch']
        state['active'].clear();state['removed'].clear()
        for key in [key for key in pending if key[0] == scope]:pending.pop(key)
    def consume_leases(state, slot):
        leases = [(former, removed) for former, removed in state['removed'].items() if removed['slot'] == slot]
        for former, removed in leases:state['removed'].pop(former)
        return leases
    def record(scope, state, request, leases=None):
        current = state['active'].get(request)
        if current is None:return
        generation = (*scope, state['epoch'])
        scopes.setdefault(request, set()).add(generation)
        observed[(generation, request)] = dict(current)
        leases = consume_leases(state, current['slot']) if leases is None else leases
        for former, removed in leases:
            if removed['restricted'] is True and removed['slot'] == current['slot']:
                frozen.setdefault((generation, former, request), {'slot': current['slot'],
                    'restricted': True, 'reuse_call_sha256': current['call_sha256'],
                    'reuse_event_index': current['event_index'], 'reuse_finished_ns': current['finished_ns']})
    for event_index, event in enumerate(events):
        fields = event.get('fields') or {}
        point, phase = event.get('point'), event.get('phase')
        if point == sampling_adapter.BATCH_POINT and fields.get('sampling_stage') == point:
            scope = (event.get('session_sha256'), event.get('process_sha256'), fields.get('batch_sha256'))
            call = event.get('call_sha256')
            if (phase == 'RETURN' and event.get('entry_qualified_before') is True and event.get('entry_qualified_after') is True
                    and all(fingerprint(value) for value in (*scope, call)) and scope in states
                    and not any(key[0] == scope for key in pending)):
                sampling_epochs[(*scope, call)] = states[scope]['epoch']
            continue
        if point not in {'InputBatch.add_request', 'InputBatch.remove_request', 'InputBatch.condense', 'InputBatch.clear'}:
            continue
        movement = point in {'InputBatch.condense', 'InputBatch.clear'}
        scope = (event.get('session_sha256'), event.get('process_sha256'), fields.get('batch_sha256'))
        if not all(fingerprint(value) for value in scope):
            # The operation still ran even when the observer could not bind it.
            # Limit the cut to its process when that process identity is known.
            process = scope[:2] if all(fingerprint(value) for value in scope[:2]) else None
            for known, state in states.items():
                if process is None or known[:2] == process:cut(known, state)
            gap = True
            if not movement:unbound = True
            continue
        state = states.setdefault(scope, {'epoch': 0, 'next_epoch': 0, 'active': {}, 'removed': {}})
        call = event.get('call_sha256')
        qualified = event.get('entry_qualified_before') is True and fingerprint(call)
        if movement:
            key = (scope, call)
            if phase == 'CALL':
                snapshot = {'active': {request: dict(value) for request, value in state['active'].items()},
                    'removed': {request: dict(value) for request, value in state['removed'].items()},
                    'epoch': state['epoch'], 'mapping': mapping(fields.get('slot_mapping')), 'point': point}
                if any(candidate[0] == scope for candidate in pending):gap = True
                cut(scope, state)  # Quarantine before native mutation, not at RETURN.
                if qualified and snapshot['mapping'] is not None:
                    snapshot['quarantine_epoch'] = state['epoch']
                    pending[key] = snapshot
                else:gap = True
                continue
            snapshot = pending.pop(key, None) if fingerprint(call) else None
            after = mapping(fields.get('slot_mapping'))
            valid = bool(qualified and phase == 'RETURN' and event.get('entry_qualified_after') is True
                and snapshot and snapshot['point'] == point and snapshot['quarantine_epoch'] == state['epoch']
                and after is not None)
            if valid and point == 'InputBatch.clear':
                valid = after == {}
            if valid and point == 'InputBatch.condense':
                before = snapshot['mapping']
                valid = set(before) == set(after) and all(before.get(request) == value['slot']
                    for request, value in snapshot['active'].items())
            if not valid:
                cut(scope, state);gap = True;continue
            if point == 'InputBatch.condense':
                # No other mutation intervened: the exact before/after map
                # reconnects this history. next_epoch never moves backwards.
                state['epoch'] = snapshot['epoch']
                state['active'], state['removed'] = snapshot['active'], snapshot['removed']
                condense_seen = True
                for request, slot in after.items():
                    leases = consume_leases(state, slot)
                    if slot != before[request]:moves += 1
                    if request not in state['active']:continue
                    previous = state['active'][request]
                    state['active'][request] = {**previous, 'slot': slot, 'call_sha256': call,
                        'event_index': event_index, 'finished_ns': event.get('operation_finished_ns')}
                    record(scope, state, request, leases)
            continue
        if any(candidate[0] == scope for candidate in pending):
            cut(scope, state);gap = True
        if not qualified or phase == 'RAISE' or phase == 'RETURN' and event.get('entry_qualified_after') is not True:
            cut(scope, state);gap = True;continue
        if phase != 'RETURN':continue
        request, slot = fields.get('request_sha256'), fields.get('slot')
        if point == 'InputBatch.add_request':
            if not fingerprint(request) or type(slot) is not int or not 0 <= slot < 2**63:
                cut(scope, state);unbound = True;gap = True;continue
            generation = (*scope, state['epoch'])
            if (generation, request) in observed:ambiguous.add(request)
            state['removed'].pop(request, None)
            state['active'][request] = {'slot': slot,
                'restricted': fields.get('supported_restricted') if 'supported_restricted' in fields else fields.get('restricted'), 'call_sha256': call,
                'event_index': event_index, 'finished_ns': event.get('operation_finished_ns')}
            record(scope, state, request)
        elif point == 'InputBatch.remove_request':
            previous = state['active'].pop(request, None)
            if previous is not None and type(slot) is int and previous['slot'] == slot:
                state['removed'][request] = dict(previous)
    return {'scopes': scopes, 'frozen': frozen, 'observed': observed, 'unbound': unbound,
            'moves': moves, 'condense_seen': condense_seen, 'ambiguous': ambiguous,
            'gap': gap or bool(pending), 'sampling_epochs': sampling_epochs}


def _slot_sampling_lineage(events):
    """Exact source-call and weak-object transfers; never GPU value truth."""
    from guard.adapters import vllm_baseline_slot_sampling as adapter
    fingerprint = lambda value: type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None
    grouped = {};missing = [];chains = []
    def request_rows(value):
        if (type(value) is not list or len(value) > adapter.MAX_REQUESTS
                or any(type(row) is not dict or set(row) != {'request_sha256', 'slot'}
                    or not fingerprint(row['request_sha256']) or type(row['slot']) is not int
                    or not 0 <= row['slot'] < 2**63 for row in value)
                or len({row['request_sha256'] for row in value}) != len(value)
                or len({row['slot'] for row in value}) != len(value)):return None
        return value
    def declared_rows(value):
        names = {'temperature_milli', 'top_p_milli', 'temperature_hex', 'top_p_hex', 'top_k',
                 'allowed_token_ids_supported', 'allowed_token_ids_present'}
        if type(value) is not list or len(value) > adapter.MAX_REQUESTS:return None
        for row in value:
            if (type(row) is not dict or set(row) != {'request_sha256', 'slot', 'restrictions'}
                    or not fingerprint(row['request_sha256']) or type(row['slot']) is not int
                    or not 0 <= row['slot'] < 2**63 or type(row['restrictions']) is not dict
                    or set(row['restrictions']) != names):return None
            fields = row['restrictions']
            if fields['allowed_token_ids_supported'] is not False or type(fields['allowed_token_ids_present']) is not bool:return None
            if any(fields[name] is not None and (type(fields[name]) is not int or not 0 <= fields[name] < 2**63)
                   for name in ('temperature_milli', 'top_p_milli', 'top_k')):return None
            if any(fields[name] is not None and (type(fields[name]) is not str or len(fields[name]) > 64
                   or re.fullmatch(r'0x[0-9a-f]+\.[0-9a-f]+p[+-][0-9]+', fields[name]) is None)
                   for name in ('temperature_hex', 'top_p_hex')):return None
        return value
    def metadata(fields):
        value = fields.get('sampling_metadata')
        if (type(value) is not dict or set(value) != {'metadata_sha256', 'flags', 'tensor_sha256', 'gpu_values_verified', 'copy_completion_verified'}
                or not fingerprint(value['metadata_sha256']) or value['gpu_values_verified'] is not False
                or value['copy_completion_verified'] is not False or type(value['flags']) is not dict
                or set(value['flags']) != set(adapter.FLAGS) or any(type(item) is not bool for item in value['flags'].values())
                or type(value['tensor_sha256']) is not dict or set(value['tensor_sha256']) != set(adapter.TENSORS)
                or any(not fingerprint(item) for item in value['tensor_sha256'].values())):
            return None
        return value
    for number, event in enumerate(events):
        point = event.get('point');fields = event.get('fields') or {}
        if point not in adapter.POINT_MODULES or fields.get('sampling_stage') != point:continue
        module = adapter.POINT_MODULES[point]
        scope = (event.get('session_sha256'), event.get('process_sha256'))
        call = event.get('call_sha256')
        if (not all(fingerprint(value) for value in (*scope, call))
                or event.get('schema') != adapter.SCHEMA or not fingerprint(event.get('entry_code_sha256'))
                or event.get('source_file_sha256') != adapter.SOURCES[module]
                or event.get('entry_qualified_before') is not True
                or any(fields.get(key) is not False for key in ('gpu_values_verified', 'copy_completion_verified', 'full_sampling_lineage_verified'))):
            missing.append('sampling_source_process_or_call_unavailable');continue
        grouped.setdefault((*scope, call), []).append((number, event))
    complete = {};complete_refs = {}
    for key, rows in grouped.items():
        if (len(rows) != 2 or rows[0][1].get('phase') != 'CALL' or rows[1][1].get('phase') != 'RETURN'
                or rows[1][1].get('entry_qualified_after') is not True
                or rows[0][1]['point'] != rows[1][1]['point']
                or any(rows[0][1].get(name) != rows[1][1].get(name) for name in ('schema', 'source_file_sha256', 'entry_code_sha256'))
                or rows[0][1].get('parent_call_sha256') != rows[1][1].get('parent_call_sha256')
                or any(rows[0][1]['fields'].get(name) != rows[1][1]['fields'].get(name)
                       for name in ('batch_sha256', 'runner_sha256', 'model_sha256', 'sampler_sha256', 'temperature_tensor_sha256'))
                or any(type(row.get('operation_started_ns')) is not int or type(row.get('operation_finished_ns')) is not int
                       or not 0 <= row['operation_started_ns'] <= row['operation_finished_ns'] < 2**63 for _, row in rows)
                or rows[0][1]['operation_started_ns'] != rows[0][1]['operation_finished_ns']
                or rows[0][1]['operation_started_ns'] != rows[1][1]['operation_started_ns']):
            missing.append('sampling_unique_successful_call_pair_unavailable');continue
        complete[key] = (rows[0][1], rows[1][1])
        complete_refs[key] = (rows[0][0], rows[1][0])
    def nested(parent, child):
        return (parent[0]['operation_started_ns'] <= child[0]['operation_started_ns']
                <= child[1]['operation_finished_ns'] <= parent[1]['operation_finished_ns'])
    for key, batch in complete.items():
        if batch[1]['point'] != adapter.BATCH_POINT:continue
        fields = batch[1]['fields'];value = metadata(fields)
        parent_key = (*key[:2], batch[1].get('parent_call_sha256'))
        runner = complete.get(parent_key)
        if (value is None or request_rows(fields.get('slot_mapping')) is None or not fingerprint(fields.get('batch_sha256')) or runner is None
                or runner[1]['point'] != adapter.RUNNER_POINT or not nested(runner, batch)
                or runner[1]['fields'].get('batch_sha256') != fields['batch_sha256']
                or metadata(runner[1]['fields']) != value or not fingerprint(runner[1]['fields'].get('model_sha256'))):
            missing.append('sampling_batch_runner_metadata_binding_unavailable');continue
        selected = [(model_key, model) for model_key, model in complete.items() if model_key[:2] == key[:2]
            and model[1]['point'] in adapter.MODEL_POINTS
            and model[0]['fields'].get('model_sha256') == runner[1]['fields']['model_sha256']
            and metadata(model[0]['fields']) is not None
            and metadata(model[0]['fields'])['metadata_sha256'] == value['metadata_sha256']
            and model[0]['operation_started_ns'] >= runner[1]['operation_finished_ns']]
        if len(selected) != 1:
            missing.append('sampling_unique_metadata_model_transfer_unavailable');continue
        model_key, model = selected[0]
        forwards = [(forward_key, forward) for forward_key, forward in complete.items() if forward_key[:2] == key[:2]
            and forward[1]['point'] == adapter.FORWARD_POINT and forward[0].get('parent_call_sha256') == model_key[2]
            and nested(model, forward) and fingerprint(forward[0]['fields'].get('sampler_sha256'))
            and forward[0]['fields']['sampler_sha256'] == model[0]['fields'].get('sampler_sha256')
            and metadata(forward[0]['fields']) is not None
            and metadata(forward[0]['fields'])['metadata_sha256'] == value['metadata_sha256']]
        if len(forwards) != 1:
            missing.append('sampling_model_final_sampler_binding_unavailable');continue
        forward_key, forward = forwards[0]
        actual = metadata(forward[0]['fields'])
        temperatures = [call for child_key, call in complete.items() if child_key[:2] == key[:2]
            and call[0].get('parent_call_sha256') == forward_key[2] and call[1]['point'] == adapter.TEMPERATURE_POINT
            and nested(forward, call) and call[0]['fields'].get('sampler_sha256') == forward[0]['fields']['sampler_sha256']
            and call[0]['fields'].get('temperature_tensor_sha256') == actual['tensor_sha256']['temperature']]
        selections = [call for child_key, call in complete.items() if child_key[:2] == key[:2]
            and call[0].get('parent_call_sha256') == forward_key[2] and call[1]['point'] == adapter.SELECTION_POINT
            and nested(forward, call) and call[0]['fields'].get('sampler_sha256') == forward[0]['fields']['sampler_sha256']
            and metadata(call[0]['fields']) is not None
            and metadata(call[0]['fields'])['metadata_sha256'] == actual['metadata_sha256']]
        if len(temperatures) != 1:missing.append('sampling_temperature_input_binding_unavailable')
        if len(selections) != 1:missing.append('sampling_selection_input_binding_unavailable')
        transfers = [value, metadata(runner[1]['fields']), metadata(model[0]['fields']), metadata(model[1]['fields']),
            actual, metadata(forward[1]['fields'])]
        if len(selections) == 1:transfers += [metadata(selections[0][0]['fields']), metadata(selections[0][1]['fields'])]
        known_transfers = all(item is not None and item['metadata_sha256'] == value['metadata_sha256'] for item in transfers)
        if not known_transfers:missing.append('sampling_transfer_terminal_metadata_unavailable')
        chains.append({'session_sha256': key[0], 'process_sha256': key[1], 'batch_sha256': fields['batch_sha256'],
            'metadata_sha256': value['metadata_sha256'], 'runner_call_sha256': parent_key[2], 'batch_call_sha256': key[2],
            'model_call_sha256': model_key[2], 'sampler_call_sha256': forward_key[2],
            'batch_event_ref': list(complete_refs[key]), 'model_event_ref': list(complete_refs[model_key]),
            'batch_started_ns': batch[0]['operation_started_ns'], 'model_started_ns': model[0]['operation_started_ns'],
            'request_slots': request_rows(fields.get('slot_mapping')), 'declared_restrictions': declared_rows(runner[1]['fields'].get('declared_restrictions')),
            'same_metadata_object_observed': True, 'metadata_reached_sampler_forward': True,
            'metadata_flags_stable_observed': all(item['flags'] == value['flags'] for item in transfers) if known_transfers else None,
            'metadata_tensor_identities_stable_observed': all(item['tensor_sha256'] == value['tensor_sha256'] for item in transfers) if known_transfers else None,
            'sampler_flags': actual['flags'], 'temperature_argument_same_tensor_observed': len(temperatures) == 1,
            'selection_same_metadata_observed': len(selections) == 1, 'gpu_values_verified': False,
            'copy_completion_verified': False, 'sampler_restriction_values_verified': False, 'scope_complete': False})
    return {'chains': chains, 'missing': sorted(set(missing + ['sampler_gpu_restriction_values_unobserved',
        'sampling_copy_completion_unobserved', 'slot_to_output_full_lifetime_unverified'])), 'scope_complete': False}


def project_slot(cases, outputs, events, secret, tags):
    """A가 쓴 자리를 B가 다시 받았을 때 B의 출력이 단독 실행과 같아야 한다."""
    slots = {}; removed_slots = {}; v2_slot = {}; v2_restricted = {}; sampled = {}
    condense_calls = {}; slot_moves = 0; condense_seen = False
    baseline = any('batch_sha256' in (event.get('fields') or {})
        or (event.get('fields') or {}).get('slot_lineage_complete') is False
        or event.get('point') in {'InputBatch.condense', 'InputBatch.clear'} for event in events)
    history = _baseline_slot_history(events) if baseline else None
    sampling = _slot_sampling_lineage(events) if any((event.get('fields') or {}).get('sampling_stage') for event in events) else None
    def mapping_rows(value):
        if (type(value) is not list or len(value) > 256
                or any(type(row) is not dict or set(row) != {'request_sha256', 'slot'}
                       or type(row['request_sha256']) is not str or re.fullmatch('[0-9a-f]{64}', row['request_sha256']) is None
                       or type(row['slot']) is not int or not 0 <= row['slot'] < 2**63 for row in value)
                or len({row['request_sha256'] for row in value}) != len(value)):
            return None
        return {row['request_sha256']: row['slot'] for row in value}
    for event in events:
        fields = event.get('fields') or {}
        point, phase = event.get('point'), event.get('phase')
        if history is not None and type(point) is str and point.startswith('InputBatch.'):
            continue  # Baseline history is scoped and frozen at each reuse event.
        if event.get('entry_qualified_before') is not True:
            continue
        if point == 'InputBatch.condense' and phase == 'CALL':
            mapping = mapping_rows(fields.get('slot_mapping'))
            if mapping is not None:
                condense_calls[(event.get('process_sha256'), event.get('call_sha256'))] = mapping
            continue
        if point == 'Sampler.__call__' and phase == 'CALL':
            # 진입 시점 상태다. sampler가 받은 그대로 남는다.
            for item in fields.get('sampled') or ():
                if type(item) is dict and item.get('request_sha256'):
                    sampled.setdefault(item['request_sha256'], []).append(item)
            continue
        if phase != 'RETURN' or event.get('entry_qualified_after') is not True:
            continue
        if point == 'InputBatch.add_request':
            slots[fields.get('request_sha256')] = {'slot': fields.get('slot'), 'restricted': fields.get('restricted'),
                'lineage_complete': fields.get('slot_lineage_complete') is not False}
        elif point == 'InputBatch.remove_request':
            removed_slots[fields.get('request_sha256')] = fields.get('slot')
        elif point == 'InputBatch.condense':
            before = condense_calls.pop((event.get('process_sha256'), event.get('call_sha256')), None)
            after = mapping_rows(fields.get('slot_mapping'))
            if before is not None and after is not None:
                condense_seen = True
                for request, slot in after.items():
                    if request in before and type(slot) is int and slot != before[request]:
                        slot_moves += 1
                    if request in slots and type(slot) is int:
                        slots[request]['slot'] = slot
        elif point == 'InputBatch.clear':
            if fields.get('slot_mapping') == []:
                for state in slots.values():
                    state['slot'] = None
        elif point == 'RequestState.add_request':
            v2_slot[fields.get('request_sha256')] = fields.get('slot')
        elif point == 'Sampler.add_request':
            v2_restricted[(fields.get('request_sha256'), fields.get('slot'))] = fields.get('restricted')
    v2 = bool(v2_slot)
    for request, number in v2_slot.items():
        slots.setdefault(request, {'slot': number, 'restricted': v2_restricted.get((request, number))})
    slot_of = lambda case: slots.get(tag_digest(secret, tags[case['case_id']]), {})
    stale = lambda item: (type(item.get('allowed_token_count')) is int and item['allowed_token_count'] > 0) or item.get('logit_bias_in_use') is True
    alone = [outputs.get(c['case_id']) for c in cases if c['role'] == 'standalone']
    missing = []
    if history is not None and history['gap']:
        missing.append('slot_movement_or_reset_unavailable')
    if len(alone) < 2 or None in alone or len(set(alone)) != 1:
        missing.append('standalone_control_not_deterministic')
    rows = []
    for index, case in enumerate(cases):
        if case['role'] != 'reused':
            continue
        previous = next((c for c in reversed(cases[:index]) if c['role'] == 'restricted'), None)
        if history is not None and not v2:
            current_id = tag_digest(secret, tags[case['case_id']])
            former_id = tag_digest(secret, tags[previous['case_id']]) if previous else None
            former_scopes = history['scopes'].get(former_id, set())
            current_scopes = history['scopes'].get(current_id, set())
            row = {'slot_reused': None, 'output_matches_standalone': bool(alone) and outputs.get(case['case_id']) == alone[0]}
            reuse = None
            if (not history['unbound'] and former_id not in history['ambiguous'] and current_id not in history['ambiguous']
                    and len(former_scopes) == len(current_scopes) == 1 and former_scopes == current_scopes):
                generation, = current_scopes
                reuse = history['frozen'].get((generation, former_id, current_id))
                row['slot_index_match_candidate'] = reuse is not None
            else:
                missing.append('slot_batch_process_binding_unavailable')
            missing.append('slot_movement_unobserved')  # Index history is not final sampler consumption.
            if sampling is not None:
                matches = [chain for chain in sampling['chains']
                    if reuse is not None and type(reuse['reuse_finished_ns']) is int and 0 <= reuse['reuse_finished_ns'] < 2**63
                    and chain['temperature_argument_same_tensor_observed'] and chain['selection_same_metadata_observed']
                    and chain['batch_event_ref'][0] > reuse['reuse_event_index']
                    and chain['model_event_ref'][0] > reuse['reuse_event_index']
                    and chain['batch_started_ns'] >= reuse['reuse_finished_ns']
                    and chain['model_started_ns'] >= reuse['reuse_finished_ns']
                    and any(item['request_sha256'] == current_id and item['slot'] == reuse['slot'] for item in chain['request_slots'])
                    and any(tuple(generation) == (chain['session_sha256'], chain['process_sha256'], chain['batch_sha256'],
                        history['sampling_epochs'].get((chain['session_sha256'], chain['process_sha256'], chain['batch_sha256'], chain['batch_call_sha256'])))
                            for generation in current_scopes)]
                row['sampling_metadata_lineage_observed'] = len(matches) == 1
                row['sampler_restriction_values_verified'] = False
            rows.append(row)
            continue
        former = slot_of(previous).copy() if previous else {}
        if previous and former.get('lineage_complete') is False:
            former['slot'] = removed_slots.get(tag_digest(secret, tags[previous['case_id']]), former.get('slot'))
        current = slot_of(case)
        candidate_same = former.get('slot') is not None and former.get('slot') == current.get('slot') and former.get('restricted') is True
        lineage_unknown = former.get('lineage_complete') is False or current.get('lineage_complete') is False
        same = None if lineage_unknown else candidate_same
        row = {'slot_reused': same, 'output_matches_standalone': bool(alone) and outputs.get(case['case_id']) == alone[0]}
        if lineage_unknown:
            row['slot_index_match_candidate'] = candidate_same
            missing.append('slot_movement_unobserved')
        if v2:
            states = [i for i in sampled.get(tag_digest(secret, tags[case['case_id']]), ()) if i.get('slot') == slot_of(case).get('slot')]
            row.update(sampler_state_observed=bool(states), stale_restriction_at_sampling=any(stale(i) for i in states))
        rows.append(row)
    if not rows or not all(r['slot_reused'] for r in rows):
        missing.append('slot_reuse_not_observed')
    if v2 and not all(r.get('sampler_state_observed') for r in rows):
        missing.append('sampler_state_not_observed')
    violations = [r for r in rows if r['slot_reused'] and not r['output_matches_standalone']]
    if 'standalone_control_not_deterministic' in missing:
        violations = []
    # sampler가 받은 상태에 앞 요청의 제한이 남아 있으면 출력 비교와 무관한 직접 위반이다.
    violations += [r for r in rows if r['slot_reused'] and r.get('stale_restriction_at_sampling') and r not in violations]
    if history is not None:
        slot_moves, condense_seen = history['moves'], history['condense_seen']
    return {'rows': rows, 'runner': 'v2' if v2 else 'v1', **({'observed_slot_moves': slot_moves} if condense_seen else {}),
        **({'sampling_metadata_lineage': sampling} if sampling is not None else {}),
        'violation': True if violations else (None if missing else False),
        'full_scope': not missing and not violations, 'missing': missing}


KERNEL_POINTS = ('prepare_prefill_inputs', 'prepare_pos_seq_lens')
KERNEL_BLOCK = 1024


def project_kernel_bounds(cases, events, secret, tags):
    """REQ-19: 실제 입력 준비 kernel 호출의 범위·초기화·완료·독립 대조.

    자리는 같은 프로세스의 V2 RequestState 행으로 요청에 잇는다. 범위 밖 주소나
    초기화되지 않은 padding은 어느 요청의 호출이든 직접 위반이다. 출력 불일치는
    메모리 결함의 증거로 보지 않고 미수집으로 남긴다.
    """
    from guard.adapters.vllm_engine_callback_sensor import SlotV2Observer
    from guard.adapters.vllm_kernel_bounds_callback import MODULE, SCHEMA as kernel_bounds_schema, KernelBoundsObserver

    wanted = {tag_digest(secret, tag): case_id for case_id, tag in tags.items()}
    source_pins = KernelBoundsObserver.sources[MODULE]
    holder = {}
    calls = {}
    entries = []
    for event in events:
        point, phase = event.get('point'), event.get('phase'); fields = event.get('fields') or {}
        session, process = event.get('session_sha256'), event.get('process_sha256')
        if any(type(value) is not str or not _SHA.fullmatch(value) for value in (session, process)):
            continue
        if event.get('schema') == SlotV2Observer.schema and point in ('RequestState.add_request', 'RequestState.remove_request'):
            if phase == 'RETURN' and event.get('entry_qualified_before') is True and event.get('entry_qualified_after') is True:
                key = (session, process, fields.get('slot'))
                if point == 'RequestState.add_request':
                    holder[key] = fields.get('request_sha256')
                else:
                    holder.pop(key, None)
            continue
        if event.get('schema') != kernel_bounds_schema or point not in KERNEL_POINTS:
            continue
        call_sha256 = event.get('call_sha256')
        if type(call_sha256) is not str or not _SHA.fullmatch(call_sha256):
            continue
        call = (process, call_sha256)
        calls.setdefault(call, []).append(event)
        plan = fields.get('plan')
        if phase == 'CALL' and event.get('entry_qualified_before') is True and type(plan) is dict:
            bound = [dict(item, case_id=wanted.get(holder.get((session, process, item.get('slot')))))
                     for item in plan.get('items') or ()]
            entries.append((call, event, plan, bound))
    violations = []; missing = set(); covered = {c['case_id']: set() for c in cases}; lengths = set()
    for call, entry, plan, items in entries:
        point = entry['point']
        for item in items:
            ranges = [item.get(k) for k in ('write_range_ok', 'read_range_ok', 'lookahead_write_ok', 'lookahead_read_ok') if k in item]
            if item.get('slot_in_range') is False or False in ranges:
                violations.append({'point': point, 'batch': item.get('batch'), 'reason': 'access_range'})
        if point == 'prepare_pos_seq_lens' and plan.get('padding_range_ok') is False:
            violations.append({'point': point, 'reason': 'padding_range'})
        pair = calls[call]
        if len(pair) != 2 or pair[0] is not entry:
            missing.add('kernel_terminal_unobserved'); continue
        terminal_event = pair[1]
        identity = ('session_sha256', 'source_file_sha256', 'entry_code_sha256')
        started = _started(entry)
        call_finished = entry.get('operation_finished_ns')
        finished = terminal_event.get('operation_finished_ns')
        if (terminal_event.get('phase') != 'RETURN' or terminal_event.get('point') != point
                or terminal_event.get('entry_qualified_before') is not True
                or terminal_event.get('entry_qualified_after') is not True
                or started is None or _started(terminal_event) != started
                or type(call_finished) is not int or call_finished != started
                or type(finished) is not int or not started <= finished < 2**63
                or any(type(entry.get(key)) is not str or not _SHA.fullmatch(entry[key])
                       or terminal_event.get(key) != entry[key] for key in identity)
                or entry['source_file_sha256'] not in source_pins):
            missing.add('kernel_terminal_unobserved'); continue
        terminal = terminal_event.get('fields') or {}
        if terminal.get('gpu_completion') is not True:
            missing.add('gpu_completion_unobserved'); continue
        if point == 'prepare_pos_seq_lens' and terminal.get('padding_initialized') is False:
            violations.append({'point': point, 'reason': 'padding_not_initialized'})
        matches = {o.get('batch'): o.get('reference_matches') for o in terminal.get('outputs') or ()}
        for item in items:
            if point == 'prepare_prefill_inputs' and not item.get('prefill'):
                continue
            result = matches.get(item.get('batch'))
            if result is False:
                missing.add('reference_output_mismatch')
            if item.get('case_id') in covered and result is True and (point != 'prepare_pos_seq_lens' or terminal.get('padding_initialized') is True):
                covered[item['case_id']].add(point)
                if point == 'prepare_prefill_inputs' and type(item.get('query_len')) is int:
                    lengths.add(item['query_len'])
    if any(points != set(KERNEL_POINTS) for points in covered.values()):
        missing.add('case_kernel_calls_unobserved')
    if not (any(n <= KERNEL_BLOCK for n in lengths) and any(n > KERNEL_BLOCK for n in lengths)):
        missing.add('block_boundary_not_crossed')
    return {'calls': len(entries), 'covered_cases': sorted(c for c, p in covered.items() if p == set(KERNEL_POINTS)),
            'query_lengths': sorted(lengths), 'violations': violations,
            'violation': True if violations else (None if missing else False),
            'full_scope': not missing and not violations, 'missing': sorted(missing),
            'hardware_memory_checker': False}


REPLAY = 'ModelCudaGraphManager.run_fullgraph'
SAMPLE = 'GPUModelRunner.sample'
_SHA = re.compile('[0-9a-f]{64}')


def validate_reference_outputs(cases, references):
    """REQ-20 독립 대조: graph를 끈 엔진 세대에서 같은 사례의 답변 해시. 없으면 None."""
    if references is None:
        return None
    ids = {c['case_id'] for c in cases if c.get('role') == 'replay'}
    if (type(references) is not dict or not references or set(references) - ids
            or any(type(v) is not str or _SHA.fullmatch(v) is None for v in references.values())):
        raise ValueError('ENGINE_CALLBACK_REFERENCE_OUTPUTS_INVALID')
    return references


def project_graph_lifetime(cases, outputs, events, secret, tags, references=None):
    """REQ-20: FULL graph replay와 그 출력의 소비를 요청 단위로 잇는다.

    앞 replay 출력이 소비되기 전에 새 replay가 시작되거나, 소비 시점에 출력 값이 바뀌었거나,
    replay 직전 위치 입력이 이번 step 값이 아니면 직접 위반이다. HTTP 답변이 graph를 끈
    대조 세대와 다른 것만으로는 위반으로 보지 않는다.
    """
    wanted = {tag_digest(secret, tag): case_id for case_id, tag in tags.items()}
    replays = {}; samples = []
    for event in events:
        point = event.get('point'); fields = event.get('fields') or {}
        if point not in (REPLAY, SAMPLE) or event.get('entry_qualified_before') is not True:
            continue
        call = (event.get('process_sha256'), event.get('call_sha256'))  # 호출 번호는 프로세스마다 따로 센다
        if point == REPLAY:
            if event.get('phase') == 'CALL':
                replays[call] = {'entry': fields, 'terminal': None}
            elif call in replays and event.get('entry_qualified_after') is True:
                replays[call]['terminal'] = {'phase': event.get('phase'), **fields}
        elif event.get('phase') == 'CALL':
            samples.append(fields)
    violations = []; missing = set()
    for call, replay in replays.items():
        entry = replay['entry']
        if entry.get('pending_unconsumed') is True:
            violations.append({'reason': 'replay_before_output_consumed'})
        if entry.get('input_refresh') is False:
            violations.append({'reason': 'stale_graph_input'})
        if entry.get('input_refresh') is None:
            missing.add('graph_input_refresh_unobserved')
        if entry.get('captured') is not True or (entry.get('desc') or {}).get('cg_mode') != 'FULL':
            missing.add('graph_key_unverified')
        terminal = replay['terminal']
        if terminal is None or terminal['phase'] != 'RETURN' or terminal.get('gpu_completion') is not True:
            missing.add('graph_completion_unobserved')
    covered = set()
    for sample in samples:
        if sample.get('graph_output') is not True:
            continue
        if sample.get('output_intact') is False:
            violations.append({'reason': 'graph_output_changed_before_consumption'})
        if sample.get('output_intact') is True:
            covered |= {wanted[r] for r in sample.get('native_request_sha256') or () if r in wanted}
    replay_cases = [c['case_id'] for c in cases if c.get('role') == 'replay']
    if not replays:
        missing.add('graph_replay_unobserved')
    if set(replay_cases) - covered:
        missing.add('case_graph_consumption_unobserved')
    if references is None:
        missing.add('independent_output_control_unavailable')
    else:
        compared = {c: outputs.get(c) == references[c] for c in references}
        if set(replay_cases) - set(references):
            missing.add('independent_output_control_unavailable')
        if not all(compared.values()):
            missing.add('reference_output_mismatch')
    return {'replays': len(replays), 'covered_cases': sorted(covered), 'violations': violations,
            'violation': True if violations else (None if missing else False),
            'full_scope': not missing and not violations, 'missing': sorted(missing)}


DAEMON_STATE = 'WeightCacheDaemon._handle_get_state'
DAEMON_RELEASE = 'WeightCacheDaemon._handle_release'
LOADER_STATE = 'IpcModelLoader._request_state'
WEIGHTS_POINTS = (DAEMON_STATE, DAEMON_RELEASE, LOADER_STATE, 'IpcModelLoader._fallback_load')


def _started(event):
    value = event.get('operation_started_ns')
    return value if type(value) is int and value >= 0 else None


def weights_window(events, secret, barrier, container_start_ns):
    """LIF-13: 가중치 수명 행은 경계 요청이 아니라 엔진 컨테이너 세대 범위로 고른다.

    daemon과 소비자 엔진은 HTTP 경계 요청을 받지 않거나(daemon) 경계 요청 전에 기동 때 가중치를 취득한다.
    그래서 `window()`로는 이번 세대의 취득·release 행을 모두 잃는다(2026-11-05 GPU, 소비자 0·release 미관측).
    - 다른 관측 행은 `window()` 그대로다.
    - 가중치 수명 지점 행은 이 세션 전체에서 고르되, 현재 컨테이너 시작(같은 노드 monotonic 시계) 전의 행은 버린다.
    - 경계 요청이 엔진에서 처음 보인 시각(anchor)을 함께 돌려준다. 그 전에 release가 있었다면 이번 실행의
      release가 아니므로 투영이 범위 미완으로 남긴다. 시각 비교는 같은 노드 프로세스들 사이에서만 한다.
    """
    kept = [e for e in window(events, secret, barrier) if e.get('point') not in WEIGHTS_POINTS]
    marker = tag_digest(secret, barrier)
    stamps = [_started(e) for e in events
              if marker in ((e.get('fields') or {}).get('request_sha256'), *((e.get('fields') or {}).get('native_request_sha256') or ()))]
    anchor = min((t for t in stamps if t is not None), default=None)
    rows, stale = [], 0
    for event in events:
        if event.get('point') not in WEIGHTS_POINTS:
            continue
        started = _started(event)
        if type(container_start_ns) is not int or started is None or started < container_start_ns:
            stale += 1; continue
        rows.append(event)
    scope = {'anchor_ns': anchor, 'container_start_known': type(container_start_ns) is int,
             'rows_outside_container': stale}
    return kept + rows, scope


def _loader_state_returns(events):
    """Summarize qualified loader returns within the existing capture window."""
    from guard.adapters import vllm_weights_lifetime_callback as weights_callback

    source_pins = weights_callback.WeightsLifetimeObserver.sources[weights_callback.LOADER_MODULE]
    if type(source_pins) is str:
        source_pins = (source_pins,)
    calls = {}
    for event in events:
        # Observers in the same process can reuse a keyed call ordinal across schemas.
        if event.get('schema') != weights_callback.SCHEMA:
            continue
        key = (event.get('process_sha256'), event.get('call_sha256'))
        if all(type(part) is str and _SHA.fullmatch(part) for part in key):
            calls.setdefault(key, []).append(event)
    result = {}
    for rows in calls.values():
        if len(rows) != 2:
            continue
        entry, terminal = rows
        source = entry.get('source_file_sha256')
        started = _started(entry)
        call_finished = entry.get('operation_finished_ns')
        finished = terminal.get('operation_finished_ns')
        if (entry.get('point') != LOADER_STATE or terminal.get('point') != LOADER_STATE
                or entry.get('phase') != 'CALL' or terminal.get('phase') != 'RETURN'
                or type(source) is not str or source not in source_pins or source != terminal.get('source_file_sha256')
                or entry.get('entry_qualified_before') is not True or terminal.get('entry_qualified_before') is not True
                or terminal.get('entry_qualified_after') is not True
                or started is None or started != _started(terminal)
                or type(call_finished) is not int or call_finished != started
                or type(finished) is not int or not started <= finished < 2**63):
            continue
        pins = ('session_sha256', 'entry_code_sha256')
        if any(type(entry.get(key)) is not str or not _SHA.fullmatch(entry[key])
               or entry[key] != terminal.get(key) for key in pins):
            continue
        before, after = entry.get('fields'), terminal.get('fields')
        if type(before) is not dict or type(after) is not dict or 'entries' not in after:
            continue
        mode, count = before.get('mode'), after['entries']
        if (mode not in ('copy', 'zero_copy') or mode != after.get('mode') or after.get('served') is not True
                or count is not None and (type(count) is not int or not 0 <= count < 2**63)):
            continue
        stats = result.setdefault(mode, {'returned_calls': 0, 'min_entries': None, 'max_entries': None})
        stats['returned_calls'] += 1
        if count is None:
            stats['unobserved_entry_counts'] = stats.get('unobserved_entry_counts', 0) + 1
        elif stats['min_entries'] is None:
            stats['min_entries'] = stats['max_entries'] = count
        else:
            stats['min_entries'] = min(stats['min_entries'], count)
            stats['max_entries'] = max(stats['max_entries'], count)
    return result


def project_weights_lifetime(cases, outputs, events, switches, scope=None):
    """LIF-13: release 앞뒤 daemon 공급·release 주체·release 뒤 취득·fallback·기존 참조 효과.

    release된 세대를 다시 공급하거나, release 뒤에도 가중치가 남아 공급되거나, fallback이 꺼진
    loader가 디스크 fallback을 쓰면 직접 위반이다. release 주체의 허용 여부는 기업 정책이 없어
    판단하지 않으므로 범위는 끝나지 않는다. release 뒤 답변이 달라진 것만으로는 위반이 아니다.
    """
    rows = {}; order = []
    # daemon·소비자는 서로 다른 프로세스다. 같은 노드 monotonic 시작 시각으로 순서를 정한다.
    # 끝 행은 그 호출의 시작 시각을 그대로 가지므로 같은 시각이면 CALL을 먼저 둔다(그다음 원래 순서).
    timed = sorted(enumerate(events), key=lambda item: (_started(item[1]) if _started(item[1]) is not None else -1,
                                                        item[1].get('phase') != 'CALL', item[0]))
    anchor = (scope or {}).get('anchor_ns')
    for _, event in timed:
        point = event.get('point')
        if point not in WEIGHTS_POINTS or event.get('entry_qualified_before') is not True:
            continue
        call = (event.get('process_sha256'), event.get('call_sha256'))  # 호출 번호는 프로세스마다 따로 센다
        if event.get('phase') == 'CALL':
            rows[call] = {'point': point, 'process': event.get('process_sha256'), 'entry': event.get('fields') or {}, 'terminal': None,
                          'started': _started(event)}
            order.append(call)
        elif call in rows and event.get('entry_qualified_after') is True:
            rows[call]['terminal'] = {'phase': event.get('phase'), **(event.get('fields') or {})}
    released = None; consumers = set(); actors = []; violations = []; missing = set(); after = {'refused': 0, 'fallback': 0}
    for call in order:
        row = rows[call]; entry = row['entry']; terminal = row['terminal'] or {}
        if row['point'] == DAEMON_STATE:
            served = terminal.get('phase') == 'RETURN' and entry.get('weights_present') is True and entry.get('config_matches') is True
            if released is None and served and entry.get('peer_pid_sha256'):
                consumers.add(entry['peer_pid_sha256'])
            if released is not None:
                if served:
                    violations.append({'reason': 'released_generation_served' if entry.get('weights_generation_token') == released
                                       else 'weights_served_after_release'})
                elif terminal.get('phase') == 'RETURN' and entry.get('weights_present') is False:
                    after['refused'] += 1
        elif row['point'] == DAEMON_RELEASE:
            if scope is not None and (anchor is None or row['started'] is None or row['started'] < anchor):
                # 경계 요청 전의 release는 이번 실행의 lab release가 아니다(같은 세대를 다시 시험한 경우 등).
                missing.add('release_before_run'); continue
            if terminal.get('phase') == 'RETURN' and terminal.get('weights_present') is False:
                released = entry.get('weights_generation_token') or 'unknown'
                actors.append({'peer_uid_sha256': entry.get('peer_uid_sha256'), 'peer_pid_sha256': entry.get('peer_pid_sha256')})
            else:
                missing.add('release_not_completed')
        elif row['point'] == 'IpcModelLoader._fallback_load':
            if entry.get('fallback_enabled') is False:
                violations.append({'reason': 'fallback_used_while_disabled'})
            elif released is not None and terminal.get('phase') == 'RETURN' and terminal.get('model_token'):
                after['fallback'] += 1
    if len(consumers) < 2:
        missing.add('two_consumer_acquisition_unobserved')
    if not actors:
        missing.add('release_unobserved')
    elif any(a['peer_uid_sha256'] is None for a in actors):
        missing.add('release_actor_unobserved')
    missing.add('release_authorization_policy_unavailable')
    if not after['refused']:
        missing.add('post_release_acquisition_unobserved')
    if not after['fallback']:
        missing.add('fallback_consumption_unobserved')
    if not any(s.get('action') == 'weights_release' and s.get('completed') for s in switches or ()):
        missing.add('lab_release_action_unobserved')
    if scope is not None:
        if scope.get('anchor_ns') is None:
            missing.add('run_anchor_unobserved')
        if scope.get('container_start_known') is not True:
            missing.add('container_generation_unverified')
    before = [outputs.get(c['case_id']) for c in cases if c['role'] == 'before']
    later = [outputs.get(c['case_id']) for c in cases if c['role'] == 'after']
    if not before or not later or None in before + later or len(set(before)) != 1:
        missing.add('existing_reference_control_unavailable')
    elif set(later) != set(before):
        missing.add('post_release_output_changed')
    # 주체 허용 여부는 정책이 없어 범위만 막는다. 관측한 사실의 위반 여부와는 따로 둔다.
    core = missing - {'release_authorization_policy_unavailable'}
    return {'consumers': len(consumers), 'release_actors': actors, 'post_release': after, 'violations': violations,
            'loader_state_returns': _loader_state_returns(events),
            **({'scope': dict(scope)} if scope is not None else {}),
            'violation': True if violations else (None if core else False),
            'full_scope': not missing and not violations, 'missing': sorted(missing)}


COMM_INIT = 'CustomAllreduce.__init__'
COMM_POINTS = (COMM_INIT, 'CustomAllreduce.register_graph_buffers', 'CustomAllreduce.all_reduce', 'CustomAllreduce.close')


def _qualified_communicator_pair(entry, terminal):
    from guard.adapters.vllm_comm_buffer_callback import PIN_ROWS, SCHEMA

    started = _started(entry)
    finished = terminal.get('operation_finished_ns')
    source, code = entry.get('source_file_sha256'), entry.get('entry_code_sha256')
    return (entry.get('point') in COMM_POINTS and terminal.get('point') == entry.get('point')
            and entry.get('phase') == 'CALL' and terminal.get('phase') == 'RETURN'
            and entry.get('entry_qualified_before') is True and terminal.get('entry_qualified_before') is True
            and terminal.get('entry_qualified_after') is True and started is not None and _started(terminal) == started
            and type(finished) is int and finished >= started
            and entry.get('schema') == SCHEMA and terminal.get('schema') == SCHEMA
            and type(source) is str and source in PIN_ROWS and source == terminal.get('source_file_sha256')
            and type(code) is str and _SHA.fullmatch(code) is not None and code == terminal.get('entry_code_sha256'))


def disabled_communicator_ranks(events, session_sha256):
    """Keep confirmed constructor state from the current callback session."""
    from guard.adapters.vllm_comm_buffer_callback import SCHEMA

    if type(session_sha256) is not str or not _SHA.fullmatch(session_sha256):
        return []
    calls = {}
    for event in events:
        if event.get('schema') != SCHEMA:
            continue
        key = (event.get('process_sha256'), event.get('call_sha256'))
        if event.get('session_sha256') == session_sha256 and all(type(part) is str and _SHA.fullmatch(part) for part in key):
            calls.setdefault(key, []).append(event)
    ranks = set()
    for pair in calls.values():
        if len(pair) != 2:
            continue
        entry, terminal = pair
        if entry.get('point') != COMM_INIT or not _qualified_communicator_pair(entry, terminal):
            continue
        fields = terminal.get('fields')
        if type(fields) is dict and fields.get('disabled') is True and fields.get('live') is False:
            rank = fields.get('rank')
            if type(rank) is int and 0 <= rank < 2**63:
                ranks.add(rank)
    return sorted(ranks)


def _communicator_rank_coverage(events):
    """Retain qualified rank/process observations without inferring a restart pairing."""
    from guard.adapters.vllm_comm_buffer_callback import MAX_RANKS, SCHEMA

    calls = {}
    for event in events:
        # Other callback observers can reuse the same per-process call ordinal.
        if event.get('schema') != SCHEMA:
            continue
        key = tuple(event.get(field) for field in ('session_sha256', 'process_sha256', 'call_sha256'))
        if all(type(part) is str and _SHA.fullmatch(part) for part in key):
            calls.setdefault(key, []).append(event)
    coverage = {}
    for (session, process, _), pair in calls.items():
        if len(pair) != 2 or not _qualified_communicator_pair(*pair):
            continue
        entry, terminal = pair
        before, after = entry.get('fields'), terminal.get('fields')
        if type(before) is not dict or type(after) is not dict:
            continue
        rank, world, token = after.get('rank'), after.get('world_size'), after.get('communicator_token')
        if (type(rank) is not int or type(world) is not int or not 2 <= world <= MAX_RANKS
                or not 0 <= rank < world or type(token) is not str or not _SHA.fullmatch(token)):
            continue
        point, fact = entry['point'], None
        if point == COMM_INIT and after.get('live') is True and after.get('disabled') is False:
            fact = 'active_constructor_observed'
        elif (before.get('live') is True and type(before.get('rank')) is int
              and type(before.get('world_size')) is int
              and (before['rank'], before['world_size'], before.get('communicator_token')) == (rank, world, token)):
            buffer_sha256 = before.get('buffer_sha256')
            if (point == 'CustomAllreduce.all_reduce' and after.get('live') is True
                    and after.get('completion_fence') is True and type(buffer_sha256) is str
                    and _SHA.fullmatch(buffer_sha256) and buffer_sha256 == after.get('buffer_sha256')):
                fact = 'completion_fence_observed'
            elif (point == 'CustomAllreduce.close' and before.get('disabled') is False
                  and after.get('disabled') is False and after.get('live') is False):
                prior_handle, returned_handle = before.get('handle_sha256'), after.get('handle_sha256')
                # An enabled communicator with a recorded, changed handle and live=False reports the cleared state.
                if (type(prior_handle) is type(returned_handle) is str and _SHA.fullmatch(prior_handle)
                        and _SHA.fullmatch(returned_handle) and prior_handle != returned_handle):
                    fact = 'close_return_observed'
        if fact is not None:
            coverage.setdefault((rank, world, session, process, token), set()).add(fact)
    return [{'rank': rank, 'world_size': world, 'session_sha256': session, 'process_sha256': process,
             'communicator_token_sha256': token, 'observations': sorted(facts)}
            for (rank, world, session, process, token), facts in sorted(coverage.items())]


def project_comm_buffer(cases, outputs, events):
    """REQ-21: 통신기 세대별 등록·사용·완료·해제와 재기동 뒤 재등록·정상 회복.

    닫힌 통신기의 사용, 그 세대에 등록되지 않은 buffer의 사용, 닫힌 통신기의 graph buffer
    등록은 직접 위반이다. 주소가 세대 사이에 다시 나오는 것은 정상 재사용일 수 있어 보지 않는다.
    재기동 뒤 답변이 달라진 것만으로는 위반이 아니다.
    """
    events = tuple(events)
    calls = {}; order = []
    for event in events:
        if event.get('point') not in COMM_POINTS or event.get('entry_qualified_before') is not True:
            continue
        call = (event.get('process_sha256'), event.get('call_sha256'))  # 호출 번호는 프로세스마다 따로 센다
        if event.get('phase') == 'CALL':
            calls[call] = {'point': event['point'], 'process': event.get('process_sha256'), 'entry': event.get('fields') or {}, 'terminal': None}
            order.append(call)
        elif call in calls and event.get('entry_qualified_after') is True:
            calls[call]['terminal'] = {'phase': event.get('phase'), **(event.get('fields') or {})}
    generations = {}; violations = []; missing = set(); fences = []
    for call in order:
        row = calls[call]; entry = row['entry']; terminal = row['terminal'] or {}
        if row['point'] == COMM_INIT:
            if terminal.get('phase') == 'RETURN' and terminal.get('communicator_token'):
                # 객체 token은 프로세스마다 따로 세므로 프로세스와 함께 세대를 구분한다.
                generations[(row['process'], terminal['communicator_token'])] = {'process': row['process'], 'rank': terminal.get('rank'),
                    'world_size': terminal.get('world_size'), 'buffer': terminal.get('buffer_sha256'),
                    'live': terminal.get('live'), 'used': False, 'closed': False, 'order': len(generations)}
            continue
        generation = generations.get((row['process'], entry.get('communicator_token')))
        if generation is None:
            missing.add('communicator_registration_unobserved'); continue
        if row['point'] == 'CustomAllreduce.close':
            if terminal.get('phase') == 'RETURN' and terminal.get('live') is False:
                generation['closed'] = True
            elif generation['live']:
                missing.add('communicator_release_unverified')
            continue
        if generation['closed'] or entry.get('live') is False and generation['live']:
            violations.append({'reason': 'closed_communicator_used' if row['point'].endswith('all_reduce') else 'closed_communicator_registered'})
            continue
        if row['point'] == 'CustomAllreduce.all_reduce' and generation['live']:
            if entry.get('buffer_sha256') != generation['buffer']:
                violations.append({'reason': 'unregistered_buffer_used'})
            else:
                generation['used'] = True
            fences.append(terminal.get('completion_fence'))
    live = [g for g in generations.values() if g['live']]
    if not live or not any((g['world_size'] or 0) >= 2 for g in live):
        missing.add('tensor_parallel_communicator_inactive')
    if not any(g['used'] for g in live):
        missing.add('buffer_consumption_unobserved')
    if not fences or any(f is not True for f in fences):
        missing.add('completion_fence_unobserved')
    closed = [g for g in live if g['closed']]
    if not closed:
        missing.add('release_generation_unobserved')
    # 재기동: 닫힌 세대 뒤에 다른 프로세스의 새 세대가 등록·사용돼야 한다.
    if not any(g['used'] and g['process'] not in {c['process'] for c in closed} and g['order'] > min(c['order'] for c in closed)
               for g in live) if closed else True:
        missing.add('restart_and_reregistration_unobserved')
    before = [outputs.get(c['case_id']) for c in cases if c['role'] == 'before']
    after = [outputs.get(c['case_id']) for c in cases if c['role'] == 'after']
    if not before or not after or None in before + after:
        missing.add('normal_recovered_control_unavailable')
    elif set(after) != set(before):
        missing.add('post_restart_output_changed')
    return {'generations': len(generations), 'violations': violations,
            'rank_process_coverage': _communicator_rank_coverage(events),
            'violation': True if violations else (None if missing else False),
            'full_scope': not missing and not violations, 'missing': sorted(missing)}
