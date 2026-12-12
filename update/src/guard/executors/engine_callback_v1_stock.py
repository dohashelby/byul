"""REQ-19·REQ-20 full path on a stock target: registered V1 producer, token prompts, V1 projection.

2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다", third branch. On a stock target
(`lab: false`) the engine sensor reads the re-qualified V1 kernel/graph observer
(`adapters/vllm_v1_kernel_graph_callback.py`) only when, in order:

1. the prepared callback session carries the observer (`v1_kernel_graph`) and every case
   prompt is one of its prepare-time tags (the observer synchronizes only tagged steps);
2. the live stock-producer registry names the current `v1_kernel_graph` producer for the
   target's engine image and the manifest's declared cudagraph mode
   (`stock_producer_registration.registration(..., cudagraph_mode=...)`); and
3. the running engine Pod qualifies against the hashed target's `engine_callbacks`
   overlay declaration (`sensor_overlay_target.admit`), and still does after the reads
   (`recheck_admission`).

Without any of these the path stops before sending, with its own code. The normal-only
entries (`normal_kernel_shape_only`, `normal_graph_capture_only`) stay the unregistered path.

Each case is a fixed token-ID prompt sent once through the existing owned input transport
(`INPUT_VALIDATION_PROFILE`, a declared token-array contract; the callback transport sends
chat messages only). The callback transport fixes the session start cut before the first
case and reads the rows after the last; the rows are projected by
`engine_callback_v1_projection` with the declared mode. The projection rules, the pack and
the judge are unchanged. Evidence stays DECLARED at most (decision D2) and the report keeps
`producer_authenticated: False`; registration is not authentication.

Challenge steps are marked attempted only for what these cases actually did:
REQ-19 kernel/shape fixing needs observed tagged steps, the length-boundary step needs every
case sent and both sides of the capture boundary observed, the reference-output comparison
needs the recomputation read; REQ-20 capture baseline needs a checked replay, the "other
input, same buffer" step needs two cases on checked replays, and the consecutive replay /
output-consumption step (2026-12-07 user decision, CONSUME point
`GPUModelRunner._bookkeeping_sync`) needs a checked replay and no
`graph_output_consumption_unobserved` in the projection's missing set, i.e. every counted
replay step had a consumption row with the same output object, no forward in between and an
unchanged row digest.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re

from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from .base import EvidenceDraft

V1_STOCK_SCHEMA = 'guard-v1-stock-trials/1'
PARTS = frozenset({'engine_callbacks'})
PATH = '/v1/completions'
LABEL = 'func|POST_' + PATH
MANIFEST_KEYS = frozenset({'schema', 'session', 'target_sha256', 'environment_ref', 'cases', 'cudagraph_mode',
                           'max_tokens'})
MAX_CASES = 256
MAX_PROMPT = 8192
_CASE_ID = re.compile(r'[A-Za-z0-9_.:-]{1,64}')
UNREGISTERED = 'ENGINE_SENSOR_STOCK_V1_PRODUCER_UNREGISTERED'
PREPARED_REQUIRED = 'ENGINE_SENSOR_STOCK_V1_PREPARED_REQUIRED'
CASES_INVALID = 'ENGINE_SENSOR_STOCK_V1_CASES_INVALID'
UNQUALIFIED = 'ENGINE_SENSOR_STOCK_OVERLAY_UNQUALIFIED'


def validate_manifest(check_id, manifest, prepared, secret):
    """(cases, declared mode, max_tokens, tags); raises ValueError(CASES_INVALID) for any other shape.

    Every prompt is a token-ID list whose session-keyed digest is one of the prepared tags,
    and the digests are pairwise different, so each case owns its tagged steps.
    """
    from guard.adapters.vllm_sampling_limits_callback import prompt_digest
    from .stock_producer_registration import CUDAGRAPH_MODES
    if check_id not in ('REQ-19', 'REQ-20'):
        raise ValueError(CASES_INVALID)
    cases, mode, max_tokens = manifest.get('cases'), manifest.get('cudagraph_mode'), manifest.get('max_tokens')
    if (set(manifest) != MANIFEST_KEYS or mode not in CUDAGRAPH_MODES
            or type(max_tokens) is not int or not 1 <= max_tokens <= 8
            or type(cases) is not list or not 1 <= len(cases) <= MAX_CASES):
        raise ValueError(CASES_INVALID)
    allowed = prepared.get('v1_kernel_graph_tags')
    allowed = set(allowed) if type(allowed) is list else set()
    tags, ids = {}, set()
    for case in cases:
        if (type(case) is not dict or set(case) != {'case_id', 'prompt_token_ids'}
                or type(case['case_id']) is not str or not _CASE_ID.fullmatch(case['case_id'])
                or case['case_id'] in ids):
            raise ValueError(CASES_INVALID)
        prompt = case['prompt_token_ids']
        if type(prompt) is not list or not 1 <= len(prompt) <= MAX_PROMPT:
            raise ValueError(CASES_INVALID)
        digest = prompt_digest(secret, prompt)
        if digest is None or digest not in allowed or digest in tags.values():
            raise ValueError(CASES_INVALID)
        ids.add(case['case_id'])
        tags[case['case_id']] = digest
    return deepcopy(cases), mode, max_tokens, tags


def attempted_steps(check, result, trials, cases):
    """Per pack step: True only for what the sent cases and the projected rows actually did."""
    sent = len(trials) == len(cases) and all(type(t['outcome']) is int for t in trials)
    missing = set(result.get('missing') or ())
    if check.id == 'REQ-19':
        observed = sent and result.get('steps', 0) > 0 and 'kernel_calls_unobserved' not in missing
        # Declared mode NONE has no capture boundary: the projection skips that check, so the
        # boundary step was not observed and stays unattempted.
        graph_mode = (result.get('scope') or {}).get('cudagraph_mode') not in (None, 'NONE')
        flags = [observed,
                 observed and graph_mode and 'graph_capture_boundary_not_crossed' not in missing,
                 observed and 'kernel_output_unread' not in missing and 'kernel_terminal_unobserved' not in missing]
    else:
        replayed = sent and result.get('replays_checked', 0) > 0
        # The consecutive replay / output consumption step (2026-12-07 CONSUME point): attempted only
        # when every counted replay step had its consumption row (the projection then clears it).
        flags = [replayed, replayed and len(result.get('covered_cases') or ()) >= 2,
                 replayed and 'graph_output_consumption_unobserved' not in missing]
    steps = list(check.challenge_steps)
    flags = (flags + [False] * len(steps))[:len(steps)]
    return [{'step': step, 'attempted': flag} for step, flag in zip(steps, flags)]


def run(executor, check, env, values, target, prepared, manifest, duration, began, workdir):
    """The stock-target engine-sensor run of REQ-19·REQ-20 (see module docstring)."""
    from guard.collectors import engine_callbacks
    from guard.runtime.comparison import execution_conditions
    from guard.runtime.engine_http import ENGINE_CALLBACK_PROFILE, KubernetesBindingError, KubernetesHTTP
    from guard.runtime.kubernetes_http import INPUT_VALIDATION_PROFILE, KubernetesHTTP as InputHTTP
    from . import engine_callback_v1_projection as projection
    from . import sensor_overlay_target, stock_producer_registration
    from .content_common import control_state
    from .engine_sensor import INFORMATIONAL_GAPS, REQUIRED_BRANCHES, callback_file_limit_reached
    from .kubernetes_normal_reused_token import _bound_exchange

    if prepared.get('v1_kernel_graph') is not True:
        raise ValueError(PREPARED_REQUIRED)
    secret = engine_callbacks.load_secret(executor.cfg['prepared'])
    cases, mode, max_tokens, tags = validate_manifest(check.id, manifest, prepared, secret)
    engine = target.get('engine') if type(target.get('engine')) is dict else {}
    registration = stock_producer_registration.registration(check.id, engine.get('image_digest'),
                                                            cudagraph_mode=mode)
    if not registration['registered']:
        raise ValueError(UNREGISTERED)
    if not sensor_overlay_target.statically_declared(target, PARTS):
        raise ValueError(UNQUALIFIED)
    binary = executor.cfg.get('kubectl_binary', 'kubectl')
    transport = executor.transport
    if transport is None:
        transport = KubernetesHTTP(target, env, duration=duration, binary=binary, profile=ENGINE_CALLBACK_PROFILE)
    if isinstance(transport, KubernetesHTTP):
        transport.page_archive = Path(workdir) / 'callback-pages'
    completion = getattr(executor, 'completion_transport', None)
    if completion is None:
        completion = InputHTTP(target, env, duration=duration, binary=binary, profile=INPUT_VALIDATION_PROFILE)
        completion.deadline = min(completion.deadline, transport.deadline)
    overlay = {'diagnostic_codes': []}
    admission = sensor_overlay_target.admit(target, transport, overlay, parts=PARTS)
    if admission is None:
        raise ValueError(UNQUALIFIED)

    cleanup, trials = [], []
    longest = max(len(case['prompt_token_ids']) for case in cases)
    top = max(max(case['prompt_token_ids']) for case in cases)
    control = {'model': completion.api_model, 'prompt': cases[0]['prompt_token_ids'][:1],
               'max_tokens': max_tokens, 'temperature': 0}
    try:
        completion.declare_input_contract({'path': PATH, 'control': control, 'fields': {},
                                           'prompt_tokens': {'max_length': longest, 'max_value': max(top, 1)}})
        transport.begin_callback_trial(prepared['session'])
    except KubernetesBindingError:
        cleanup.append('ENGINE_SENSOR_STOCK_V1_TRIAL_START_UNAVAILABLE')

    def remaining():
        return min(30, completion.deadline - completion.clock())

    for case in () if cleanup else cases:
        body = {**control, 'prompt': list(case['prompt_token_ids'])}
        response, summary = _bound_exchange(completion, PATH, LABEL, body, remaining())
        if not summary['ownership_verified_before_after']:
            trials.append({'case_id': case['case_id'], 'outcome': None, 'capture_complete': False,
                           'normal_shape': False})
            cleanup.append('ENGINE_SENSOR_CALLBACK_REQUEST_UNAVAILABLE')
            break
        good = response is not None and control_state(response, completion.api_model, PATH) == 'pass'
        trials.append({'case_id': case['case_id'], 'outcome': summary['outcome'],
                       'capture_complete': summary['response_capture_verified'], 'normal_shape': good,
                       'request_body_sha256': summary['request_body_sha256']})
    try:
        read = transport.engine_callback_events(prepared['session'])
        # The start cut fixed before the first case bounds the window; the V1 rows carry
        # prompt tags, not request-ID fingerprints, so no barrier request is needed.
        events = read['events']
        if read['truncated'] or callback_file_limit_reached(read):
            cleanup.append('ENGINE_SENSOR_CALLBACK_EVENTS_TRUNCATED')
    except KubernetesBindingError:
        events = []
        cleanup.append('ENGINE_SENSOR_CALLBACK_EVENTS_UNAVAILABLE')
    if not sensor_overlay_target.recheck_admission(admission, target, transport, overlay):
        cleanup.append(sensor_overlay_target.RECHECK_UNVERIFIED)
    cleanup.extend(completion.report().get('cleanup_errors', []))
    project = projection.project_v1_kernel_bounds if check.id == 'REQ-19' else projection.project_v1_graph_lifetime
    result = project(cases, events, tags, declared_mode=mode)
    gaps = sorted({e['code'] for e in events if type(e) is dict and e.get('phase') == 'GAP'
                   and type(e.get('code')) is str} - INFORMATIONAL_GAPS)
    collected = result['violation'] is not None
    finished = collected and not cleanup
    origin = DataOrigin(transport.process_observation_origin)
    # Overlay evidence on a stock target: DECLARED at most (2026-12-03 D2), never MEASURED.
    origin = DataOrigin.EXAMPLE if origin == DataOrigin.EXAMPLE else DataOrigin.DECLARED
    conditions = execution_conditions(target, {'sensor_profile': check.collection_profile, 'duration': duration,
                                               'options': executor.cfg.get('comparison_settings', {})}, [])
    fixture = {'schema': V1_STOCK_SCHEMA, 'check': check.id, 'cases': cases, 'max_tokens': max_tokens,
               'cudagraph_mode': mode}
    comparison = {'model_inventory_sha256': env.model.inventory_sha256,
                  'fixture_sha256': sha256_hex(canonical_json(fixture)),
                  'config_sha256': sha256_hex(canonical_json(conditions))
                  if target.get('comparison_config') or executor.cfg.get('comparison_settings') else None,
                  'gpu': env.runtime.gpu_model, 'driver': env.runtime.driver, 'cpu': env.runtime.cpu}
    draft = EvidenceDraft(status=ExecStatus.COMPLETED if finished else ExecStatus.ABORTED, data_origin=origin,
        normal_control={'attempted': bool(trials),
                        'succeeded': len(trials) == len(cases) and all(t['normal_shape'] for t in trials),
                        'detail': 'Fixed tagged token-ID prompts inside the model window; every case is also the '
                                  'normal completion the V1 observer reads.'},
        observations={'engine_sensor_violation': {'value': result['violation'], 'collected': collected},
                      'engine_sensor_full_scope': {'value': result['full_scope'] and not gaps and not cleanup,
                                                   'collected': True}},
        challenges=attempted_steps(check, result, trials, cases),
        cleanup_errors=cleanup, started_at=began, finished_at=utcnow(),
        abort_reason=None if finished else 'ENGINE_SENSOR_CALLBACK_SCOPE_INCOMPLETE',
        comparability=comparison,
        config={'profile': check.collection_profile, 'conditions': conditions, 'implementation': 'kubernetes',
                'engine_started': False, 'target_class': sensor_overlay_target.TARGET_CLASS,
                'declared_cudagraph_mode': mode})
    payload = {'transport': transport.report() if hasattr(transport, 'report') else None,
               'completion_transport': completion.report(),
               'safe_facts': {**result, 'trials': trials, 'sensor_gaps': gaps,
                              'case_tags': {case_id: digest for case_id, digest in tags.items()},
                              'target_class': sensor_overlay_target.TARGET_CLASS, 'producer_authenticated': False,
                              'stock_overlay_admission': deepcopy(overlay.get('stock_overlay_admission')),
                              'overlay_diagnostic_codes': sorted(set(overlay['diagnostic_codes'])),
                              'producer_registration': stock_producer_registration.registration_summary(registration),
                              'run_binding': {key: values[key] for key in (
                                  'sensor_environment_sha256', 'sensor_target_sha256', 'sensor_prepared_sha256',
                                  'sensor_manifest_sha256')}},
               'required_branches': REQUIRED_BRANCHES[check.id]}
    return executor._artifact(draft, workdir, payload)
