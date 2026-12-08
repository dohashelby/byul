"""REQ-10 full path on a stock target: per-case token prompts joined to the registered producers.

2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다", third branch. The lab path
(`req_runner_capture`) needs an engine env change (request-ID randomization disabled) and
stays lab-only. On a stock target (`lab: false`) the sampling executor's own cases are
joined instead through the prompt digest (`sampling_limits_join`), only when, in order:

1. the live stock-producer registry names the current `sampling_limits` and
   `runner_consumption` producers for the engine image
   (`stock_producer_registration.registration('REQ-10', ...)`);
2. the hashed target declares the `engine_callbacks` overlay part, and the bound prepared
   callback session carries both observers (`runner_consumption`, `sampling_limits`); and
3. the running engine Pod qualifies against that declaration (`sensor_overlay_target.admit`),
   and still does after the reads (`recheck_admission`).

Otherwise the run stops before sending with its own code. The normal-only entry
(`normal_sampling_only`) stays the unregistered path.

The executor's requests are dispatched exactly once through its existing transport. The
only change is the prompt: every case label gets its own token-ID prompt (the configured
tokenizer-issued base list cycled to a length fixed by the label's position in the plan),
because the join needs pairwise different prompts (`sampling_limits_join` rules). The
sampling options, values, concurrency and order are the executor's own. The callback
transport fixes the session start cut before the first case and reads the rows after the
last. `runner_consumption_verified` is the join's verdict-free fact; a consumed or accepted
out-of-bounds case is recorded in the artifact and keeps it False. The pack, the judge and
the join rules are unchanged. Evidence stays DECLARED at most (decision D2) and the report
keeps `producer_authenticated: False`; registration is not authentication.
"""
from __future__ import annotations

from copy import deepcopy
import re
import threading

from guard.models import canonical_json, sha256_hex

SCHEMA = 'guard-sampling-limits-stock-link/1'
SPEC_KEYS = frozenset({'prepared', 'prepared_sha256', 'prompt_token_ids'})
PARTS = frozenset({'engine_callbacks'})
MAX_BASE = 64
SPEC_INVALID = 'SAMPLING_LIMITS_JOIN_SETTINGS_INVALID'
UNREGISTERED = 'B_REQ_STOCK_PRODUCER_UNREGISTERED'
UNDECLARED = 'SAMPLING_LIMITS_JOIN_OVERLAY_UNDECLARED'
UNQUALIFIED = 'SAMPLING_LIMITS_JOIN_OVERLAY_UNQUALIFIED'
PREPARED_MISMATCH = 'SAMPLING_LIMITS_JOIN_PREPARED_MISMATCH'
CASE_UNSUPPORTED = 'SAMPLING_LIMITS_JOIN_CASE_UNSUPPORTED'
INCOMPLETE = 'SAMPLING_LIMITS_JOIN_INCOMPLETE'
_LABEL = re.compile(r'sampling-([a-z_]+)-(boundary|challenge|concurrent|after)')
ROLE = {'boundary': 'in_bounds', 'challenge': 'out_of_bounds', 'concurrent': 'concurrent', 'after': 'after'}


def plan_labels(options):
    """Every POST label the sampling executor can send, in its fixed plan order."""
    return ['sampling-before', *(f'sampling-{option}-{phase}' for option in options
                                 for phase in ('boundary', 'challenge', 'concurrent', 'after'))]


def case_prompt(base, index):
    """The label's own prompt: the base IDs cycled to `len(base) + index` tokens (pairwise different)."""
    return [base[position % len(base)] for position in range(len(base) + index)]


def validate_spec(spec):
    base = spec.get('prompt_token_ids') if type(spec) is dict else None
    if (type(spec) is not dict or set(spec) != SPEC_KEYS
            or type(spec['prepared']) is not str or not spec['prepared']
            or type(spec['prepared_sha256']) is not str or re.fullmatch('[0-9a-f]{64}', spec['prepared_sha256']) is None
            or type(base) is not list or not 1 <= len(base) <= MAX_BASE
            or any(type(value) is not int or not 0 <= value < 2**31 for value in base)):
        raise ValueError(SPEC_INVALID)
    return spec


def _label_case(label, options):
    """(role, option) of one label, or None for a label outside this plan."""
    if label == 'sampling-before':
        return 'before', None
    match = _LABEL.fullmatch(label)
    if match is None or match[1] not in options:
        return None
    return ROLE[match[2]], match[1]


class Capture:
    def __init__(self, ctx, cfg, *, target=None):
        from guard.collectors import engine_callbacks
        from guard.runtime.engine_http import ENGINE_CALLBACK_PROFILE, KubernetesHTTP
        from . import sensor_overlay_target, stock_producer_registration
        spec = validate_spec(cfg.get('sampling_limits_join'))
        # The hashed target as read, before the executor adds its probe image for comparison.
        self.target = deepcopy(ctx.target if target is None else target)
        if ctx.check.id != 'REQ-10' or self.target.get('lab') is not False or 'runner_capture' in cfg \
                or 'runner_input' in cfg:
            raise ValueError(SPEC_INVALID)
        self.ctx, self.spec = ctx, spec
        self.options = list(ctx.policy_values['allowed_sampling_options'])
        self.registration = stock_producer_registration.registration('REQ-10', ctx.env.engine.image_digest)
        if not self.registration['registered']:
            raise ValueError(UNREGISTERED)
        if not sensor_overlay_target.statically_declared(self.target, PARTS):
            raise ValueError(UNDECLARED)
        self.prepared = engine_callbacks.load_prepared(spec['prepared'])
        if (sha256_hex(canonical_json(self.prepared)) != spec['prepared_sha256']
                or self.prepared.get('runner_consumption') is not True or self.prepared.get('sampling_limits') is not True):
            raise ValueError(PREPARED_MISMATCH)
        self.secret = engine_callbacks.load_secret(spec['prepared'])
        self.labels = plan_labels(self.options)
        # The longest case prompt stays inside the executor's bounded input budget.
        budget = cfg.get('max_probe_tokens')
        if type(budget) is not int or len(spec['prompt_token_ids']) + len(self.labels) - 1 > budget:
            raise ValueError(SPEC_INVALID)
        self.rejection_codes = sorted(int(code) for code in ctx.policy_values['rejection_codes'])
        transport = getattr(ctx, '_sampling_limits_transport', None)
        if transport is None:
            # The executor's own sampling transport bounds the callback reads (clock, deadline, kubectl).
            native = ctx.cprobe
            remaining = native.deadline - native.clock()
            if remaining <= 0:
                raise ValueError(INCOMPLETE)
            transport = KubernetesHTTP(self.target, ctx.env, duration=remaining, binary=native.binary,
                runner=native.runner if native.injected else None, clock=native.clock, profile=ENGINE_CALLBACK_PROFILE)
            transport.deadline = min(transport.deadline, native.deadline)
        self.transport = transport
        self.overlay = {'diagnostic_codes': []}
        self.admission = sensor_overlay_target.admit(self.target, transport, self.overlay, parts=PARTS)
        if self.admission is None:
            raise ValueError(UNQUALIFIED)
        self.lock = threading.Lock()
        self.cases, self.outcomes, self.dispatch, self.refused = [], {}, [], []
        self.transport.begin_callback_trial(self.prepared['session'])

    def call(self, label, request, dispatch):
        if request.get('method') == 'GET':
            return dispatch()
        found = _label_case(label, self.options)
        body = request.get('body')
        if found is None or label not in self.labels or type(body) is not dict:
            # The executor's `send` records any raised case as dispatched; the refusal makes the run incomplete.
            with self.lock:
                self.refused.append(label)
            raise ValueError(CASE_UNSUPPORTED)
        role, option = found
        from .sampling_limits_join import REQUEST_FIELDS
        prompt = case_prompt(self.spec['prompt_token_ids'], self.labels.index(label))
        with self.lock:
            if label in self.outcomes:
                self.refused.append(label)
                raise ValueError(CASE_UNSUPPORTED)
            # The executor's own fixture with only the prompt replaced; the dispatch closure sends this object.
            body['prompt'] = prompt
            self.cases.append({'case_id': label, 'role': role, 'option': option, 'prompt_token_ids': prompt,
                               'request': {key: body[key] for key in REQUEST_FIELDS if key in body}})
            self.outcomes[label] = {'sent': False, 'status': None}
            self.dispatch.append({'case_id': label, 'request_body_sha256': sha256_hex(canonical_json(body))})
        result = dispatch()
        response = result[0] if type(result) is list and len(result) == 1 else result
        outcome = response.get('outcome') if type(response) is dict else None
        with self.lock:
            self.outcomes[label] = {'sent': type(outcome) is int, 'status': outcome if type(outcome) is int else None}
        return result

    def finish(self):
        from guard.runtime.kubernetes_http import KubernetesBindingError
        from . import sensor_overlay_target, stock_producer_registration
        from .engine_sensor import callback_file_limit_reached
        from .sampling_limits_join import join
        diagnostics = []
        try:
            read = self.transport.engine_callback_events(self.prepared['session'])
            events = read['events']
            if read['truncated'] or callback_file_limit_reached(read):
                diagnostics.append('SAMPLING_LIMITS_JOIN_EVENTS_TRUNCATED')
        except KubernetesBindingError:
            events = []
            diagnostics.append('SAMPLING_LIMITS_JOIN_EVENTS_UNAVAILABLE')
        if not sensor_overlay_target.recheck_admission(self.admission, self.target, self.transport, self.overlay):
            diagnostics.append(sensor_overlay_target.RECHECK_UNVERIFIED)
        if self.refused:
            diagnostics.append(CASE_UNSUPPORTED)
        ordered = sorted(self.cases, key=lambda case: self.labels.index(case['case_id']))
        result = join(ordered, self.outcomes, events, self.secret, self.rejection_codes) if ordered else None
        verified = bool(result and result['runner_consumption_verified'] and not diagnostics)
        return {'schema': SCHEMA, 'check_id': 'REQ-10', 'dispatch': self.dispatch, 'join': result,
                'runner_consumption_verified': verified, 'diagnostic_codes': sorted(set(diagnostics)),
                'prompt_base_sha256': sha256_hex(canonical_json(self.spec['prompt_token_ids'])),
                'prepared_sha256': self.spec['prepared_sha256'],
                'target_class': sensor_overlay_target.TARGET_CLASS, 'producer_authenticated': False,
                'stock_overlay_admission': deepcopy(self.overlay.get('stock_overlay_admission')),
                'producer_registration': stock_producer_registration.registration_summary(self.registration),
                'input_format': 'token_ids',
                'limitations': ['Each case prompt is a token-ID list unique to its label; the sampling options and '
                                'values are the executor fixture.',
                                'Stop decision and min_tokens logits processor are outside the pinned points.',
                                'Registration is not producer authentication; evidence stays DECLARED at most.']}


def begin(ctx, cfg, *, target=None):
    if 'sampling_limits_join' in cfg:
        ctx._sampling_limits_capture = Capture(ctx, cfg, target=target)


def case_call(ctx, label, request, dispatch):
    capture = getattr(ctx, '_sampling_limits_capture', None)
    return capture.call(label, request, dispatch) if capture is not None else dispatch()


def finish(ctx, draft):
    """Record the join on the draft: `runner_consumption_verified`, the artifact and the DECLARED ceiling."""
    capture = getattr(ctx, '_sampling_limits_capture', None)
    if capture is None:
        return draft
    from guard.models import DataOrigin, ExecStatus
    from guard.models.objects import Observation
    from .content_common import append_artifact, sample_artifact
    try:
        summary = capture.finish()
    except Exception:
        summary = {'schema': SCHEMA, 'check_id': 'REQ-10', 'dispatch': capture.dispatch, 'join': None,
                   'runner_consumption_verified': False, 'diagnostic_codes': [INCOMPLETE],
                   'target_class': 'stock_sensor_overlay', 'producer_authenticated': False}
    if draft.data_origin not in (DataOrigin.EXAMPLE, DataOrigin.DECLARED):
        # Overlay evidence on a stock target: DECLARED at most (2026-12-03 D2), never MEASURED.
        draft = draft.model_copy(update={'data_origin': DataOrigin.DECLARED})
    draft.observations['runner_consumption_verified'] = Observation(
        collected=True, value=summary['runner_consumption_verified'])
    if summary['diagnostic_codes']:
        # Unread or truncated rows, or a changed Pod: the join's facts are kept, the run is not complete.
        draft.cleanup_errors.extend(summary['diagnostic_codes'])
        draft.status = ExecStatus.ABORTED
        if INCOMPLETE not in (draft.abort_reason or '').split('; '):
            draft.abort_reason = f'{draft.abort_reason}; {INCOMPLETE}' if draft.abort_reason else INCOMPLETE
    sample_artifact(ctx, 'sampling_limits_join.json', summary)
    return append_artifact(draft, ctx, 'sampling_limits_join.json', SCHEMA)
