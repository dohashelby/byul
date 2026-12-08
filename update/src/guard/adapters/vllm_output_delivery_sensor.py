"""REQ-12 output delivery member of the /37·/38 campaign composites (2026-12-07 user decision).

The late A output's recipient is observed directly (decision "REQ-12 새 관측"): every output
object the engine makes for a request state, every hand-off into a per-request collector and
every output taken from a collector is one OUTPUT_DELIVERY row, with the ASGI request and
invocation context of the task that runs the call. A take (`RequestOutputCollector.get` /
`get_nowait`) runs inside the per-request generate task (`out = q.get_nowait() or await q.get()`
in `AsyncLLM.generate`), so its context is the recipient connection's ASGI invocation.

Installed unchanged next to the composite (`guard_lifecycle_output.py`, exact SHA-256 in the
composite's FILES) and configured over the same private /8 base after the other members. It adds
no module and no source pin: `vllm.v1.engine.output_processor` is already pinned by its full
source SHA-256 (/8 row c72d0149… for 0.31.0, /25 row e47b86cd… for 0.30.0; both verified on the
installed images by the 2026-12-06 requalification MODULE rows) and the base loader runs only
the checked code. The wrapped functions were reviewed on those exact bytes, function by function
(`assets/vllm_output_delivery_review.json`; the five wrapped bodies are identical in both).

Rows (`vllm_output_delivery_metadata.validate_row`):
- OutputProcessor.add_request: CALL and RETURN/RAISE. This member wraps outside the base /8
  wrapper, so the base NATIVE rows of the same call (they carry the native request fingerprint)
  lie between this call's CALL and RETURN rows; the consumer joins them. RETURN names the request
  state the call stored and the collector it was given.
- RequestState.make_request_output: one RETURN row per output object made (a call returning None
  made no output and writes nothing).
- RequestOutputCollector.put: one RETURN (or RAISE) row naming the provided output and the output
  the collector holds afterwards (the same object, or the pending one it was merged into).
- RequestOutputCollector.get / get_nowait: one RETURN row per output taken (None is not a take).
A snapshot that fails still writes its row with `sample_complete: false`; the consumer then
refuses the whole recording instead of reading a missing row as "not delivered".

Tracked scope (row volume; the shared composite recording, bounded at 2048 rows per process
recording, also serves LIF-07·10·12·14 and REQ-05):
- Declared selector, no heuristic: an ASGI invocation is selected only when it carries exactly
  one `X-Request-Id` header that fully matches `SELECTOR`, the REQ-12 A/B request-ID namespace
  (`byul-req12-<32 hex token>-shared`). The REQ-12 executor (`kubernetes_request_attempts`)
  builds that ID for its disconnect (A) and replacement (B) cases only, and the closed REQ-12
  transport (`runtime.kubernetes_http._attempt_request`) refuses any other form for them; its
  normal and after cases use `-normal` / `-after` and are never selected, and no other executor
  sends this namespace. The header is read from the ASGI scope in `route_scope` (the base's own
  read, repeated), never hashed or kept: only the base invocation nonce of a selected request is
  remembered (`MAX_SELECTED` per process; past it nothing more is selected and REQ-12 fails
  closed with its binding codes). Without a selected invocation the member records nothing.
- Only an add_request call that runs inside a live, selected ASGI invocation is followed. Its
  request state and collector receive nonces there; make, put and take rows are written only for
  an object that already holds one (`Identities.known` never creates an entry). A generate task
  takes only from the collector its own add_request call passed, so every take of a tracked
  request is followed.
- Hard member cap: at most `MAX_MEMBER_ROWS` OUTPUT_DELIVERY rows per process recording. The
  row that reaches the cap is written as an unavailable sample with `bound_reached: true`
  (consumer codes REQ12_OUTPUT_DELIVERY_SAMPLE_INCOMPLETE + REQ12_OUTPUT_DELIVERY_ROW_CAP_REACHED)
  and nothing more is written, so the member can never take the shared bound.
- Worst case for one REQ-12 run (A: stream, max_tokens 8; B: non-stream, max_tokens 1, n 1):
  A add_request CALL+RETURN 2, at most 8 step outputs + 1 abort output made 9, put 9, taken at
  most 9 (merges only lower it) = 29; B add_request 2 + make 1 + put 1 + take 1 = 5; total 34.
  `MAX_MEMBER_ROWS` = 64 (under 2 x 34 = 68, 64 / 2048 = 3.1 % of the shared bound).

Read only, nonces only:
- attributes are read from the instance `__dict__` or a slot member descriptor; no property,
  `__getattr__` or method of an engine object is executed (a plain dict `get` on
  `request_states` is the only lookup);
- no request ID, prompt, token, text or output value is hashed or kept. Collectors, request
  states and outputs are named by session nonces (`route_nonce`), held through weak references
  only;
- observation failures are swallowed; native results, exceptions and cancellation pass through
  unchanged.
"""
from __future__ import annotations

import functools
import inspect
import os
import re
import sys
import threading
import types
import weakref

EVENT = 'OUTPUT_DELIVERY'
SCHEMA = 'guard-native-output-delivery/1'
MODULE = 'vllm.v1.engine.output_processor'
# Points this member adds to the /8 table (the base already wraps OutputProcessor.add_request).
ADDED = {'RequestState': ('make_request_output',),
         'RequestOutputCollector': ('put', 'get', 'get_nowait')}
BASE_WRAPPED = frozenset({'OutputProcessor.add_request'})
POINTS = frozenset({'OutputProcessor.add_request', 'RequestState.make_request_output',
                    'RequestOutputCollector.put', 'RequestOutputCollector.get',
                    'RequestOutputCollector.get_nowait'})
TAKES = frozenset({'RequestOutputCollector.get', 'RequestOutputCollector.get_nowait'})
PHASES = frozenset({'CALL', 'RETURN', 'RAISE'})
# Interpreter of the reviewed engine images (0.30.0 and 0.31.0: CPython 3.12.3).
RUNTIMES = frozenset({'cpython-3.12.3'})
SOURCE_ADDITIONS = {}
MAX_IDENTITIES = 4096
NONCE = re.compile('[0-9a-f]{64}')
# Declared REQ-12 A/B request-ID namespace (the executor's `byul-req12-<token>-shared` ID).
SELECTOR = re.compile(rb'byul-req12-[0-9a-f]{32}-shared')
MAX_SELECTED = 8  # Selected ASGI invocations per process (REQ-12 sends two per session).
MAX_MEMBER_ROWS = 64  # OUTPUT_DELIVERY rows per process recording (worst case 34, see above).




def fields(value, names):
    """Instance `__dict__` entries or slot member values; nothing else is executed."""
    try:
        data = object.__getattribute__(value, '__dict__')
    except (AttributeError, TypeError):
        data = {}
    data = data if type(data) is dict else {}
    found = {}
    for name in names:
        if name in data:
            found[name] = data[name]
            continue
        descriptor = inspect.getattr_static(type(value), name, None)
        if type(descriptor) is types.MemberDescriptorType:
            try:
                found[name] = descriptor.__get__(value, type(value))
            except (AttributeError, TypeError):
                pass
    return found


class Identities:
    """Bounded per-process session nonces for live objects; no strong reference is kept.

    A reused address cannot resurrect an earlier nonce: the weak reference's referent is
    compared on lookup and an expired entry is dropped by its own callback only. `known` never
    creates an entry, so only tracked request states and collectors ever hold one.
    """
    def __init__(self, nonce, pid=os.getpid):
        self.nonce, self.pid, self.lock, self.entries = nonce, pid, threading.RLock(), {}
        self.selected, self.rows, self.owner = set(), 0, pid()

    def _fresh(self):
        if self.pid() != self.owner:
            # A child must not reuse the parent's lock, identities, selection or row count
            # (it writes its own recording).
            self.lock, self.entries, self.owner = threading.RLock(), {}, self.pid()
            self.selected, self.rows = set(), 0

    def select(self, invocation):
        """Remember one selected ASGI invocation nonce; past MAX_SELECTED nothing more is selected."""
        if type(invocation) is not str or NONCE.fullmatch(invocation) is None:
            return False
        self._fresh()
        with self.lock:
            if invocation not in self.selected and len(self.selected) >= MAX_SELECTED:
                return False
            self.selected.add(invocation)
            return True

    def is_selected(self, invocation):
        self._fresh()
        with self.lock:
            return type(invocation) is str and invocation in self.selected

    def admit(self):
        """'row' while under the member cap, 'bound' for the row that reaches it, then None."""
        self._fresh()
        with self.lock:
            if self.rows >= MAX_MEMBER_ROWS:
                return None
            self.rows += 1
            return 'bound' if self.rows == MAX_MEMBER_ROWS else 'row'

    def known(self, value, kind):
        if value is None:
            return None
        self._fresh()
        with self.lock:
            entry = self.entries.get((kind, id(value)))
            return entry[1] if entry is not None and entry[0]() is value else None

    def identify(self, value, kind):
        if value is None:
            return None
        self._fresh()
        with self.lock:
            key = (kind, id(value))
            entry = self.entries.get(key)
            if entry is not None and entry[0]() is value:
                return entry[1]
            self.entries.pop(key, None)
            if len(self.entries) >= MAX_IDENTITIES:
                return None
            entries, lock = self.entries, self.lock

            def expired(ref, key=key):
                with lock:
                    current = entries.get(key)
                    if current is not None and current[0] is ref:
                        entries.pop(key, None)
            try:
                ref = weakref.ref(value, expired)
            except TypeError:
                return None
            token = self.nonce('output-delivery-' + kind)
            if type(token) is not str or NONCE.fullmatch(token) is None:
                return None
            entries[key] = (ref, token)
            return token


def blank(point, phase, call, runtime, bound_reached=False):
    return {'schema': SCHEMA, 'point': point, 'phase': phase, 'call_sha256': call,
            'asgi_request_sha256': None, 'asgi_invocation_sha256': None, 'asgi_context_live': False,
            'collector_sha256': None, 'state_sha256': None, 'output_sha256': None,
            'stored_output_sha256': None, 'output_present': False, 'sample_complete': False,
            'bound_reached': bound_reached is True, 'observer_runtime': runtime}


def selected_header(scope):
    """True only for exactly one X-Request-Id header fully matching SELECTOR (read like the base)."""
    if type(scope) is not dict:
        return False
    headers = scope.get('headers', ())
    values = ([pair[1] for pair in headers if type(pair) in (list, tuple) and len(pair) == 2
               and type(pair[0]) is bytes and pair[0].lower() == b'x-request-id']
              if type(headers) in (list, tuple) and len(headers) <= 64 else [])
    return (len(values) == 1 and type(values[0]) is bytes and 0 < len(values[0]) <= 512
            and SELECTOR.fullmatch(values[0]) is not None)


class DeliveryObservation:
    """Mixed into the composite's private base.Observer."""
    def delivery_context(self):
        context = self.delivery_base._ROUTE_REQUEST.get()
        context = context if type(context) is dict else {}
        live = context.get('pid') == self.delivery_base.os.getpid() and context.get('closed') is False
        return context, live

    def delivery_tracked(self):
        """add_request is tracked only inside a live ASGI invocation selected by SELECTOR."""
        context, live = self.delivery_context()
        return (live and context.get('request') is not None
                and self.delivery_ids.is_selected(context.get('invocation')))

    def delivery_select(self, scope, context):
        """Select the invocation of a REQ-12 A/B request (declared ID namespace only)."""
        if type(context) is dict and context.get('request') is not None and selected_header(scope):
            self.delivery_ids.select(context.get('invocation'))

    def delivery_snapshot(self, point, args, kwargs, result, phase, call):
        """The row for this call, or None when it concerns no tracked state or collector."""
        context, live = self.delivery_context()
        owner = args[0] if args else None
        ids = self.delivery_ids
        collector = state = output = stored = None
        if point == 'OutputProcessor.add_request':
            collector = args[5] if len(args) > 5 else kwargs.get('queue')
            if phase == 'RETURN':
                request = args[1] if len(args) > 1 else kwargs.get('request')
                native = fields(request, ('request_id',)).get('request_id')
                states = fields(owner, ('request_states',)).get('request_states')
                state = states.get(native) if type(states) is dict and type(native) is str else None
            identified = {'collector_sha256': ids.identify(collector, 'collector'),
                          'state_sha256': ids.identify(state, 'state')}
        elif point == 'RequestState.make_request_output':
            state, output = owner, result
            tracked = ids.known(state, 'state')
            if tracked is None:
                return None
            collector = fields(owner, ('queue',)).get('queue')
            identified = {'collector_sha256': ids.known(collector, 'collector'), 'state_sha256': tracked}
        else:
            collector = owner
            tracked = ids.known(collector, 'collector')
            if tracked is None:
                return None
            identified = {'collector_sha256': tracked}
            if point == 'RequestOutputCollector.put':
                output = args[1] if len(args) > 1 else kwargs.get('output')
                stored = fields(owner, ('output',)).get('output') if phase == 'RETURN' else None
            else:
                output = result
        identified.update(output_sha256=ids.identify(output, 'output'),
                          stored_output_sha256=ids.identify(stored, 'output'))
        identified = {key: identified.get(key) for key in
                      ('collector_sha256', 'state_sha256', 'output_sha256', 'stored_output_sha256')}
        # Every object the row names must carry a nonce (a collector outside the tracked set is
        # named None on a make row: no tracked put can follow it).
        complete = all(identified[key] is not None for key, value in
                       (('state_sha256', state), ('output_sha256', output), ('stored_output_sha256', stored))
                       if value is not None)
        if point == 'OutputProcessor.add_request' and collector is not None and identified['collector_sha256'] is None:
            complete = False
        # Objects each row must name (`vllm_output_delivery_metadata.validate_row`).
        required = ((state,) if point == 'OutputProcessor.add_request' and phase == 'RETURN'
                    else () if point == 'OutputProcessor.add_request'
                    else (state, output) if point == 'RequestState.make_request_output'
                    else (collector, output, stored) if point == 'RequestOutputCollector.put' and phase == 'RETURN'
                    else (collector, output))
        if not complete or any(value is None for value in required):
            return blank(point, phase, call, self.delivery_runtime)
        return {'schema': SCHEMA, 'point': point, 'phase': phase, 'call_sha256': call,
                'asgi_request_sha256': context.get('request'),
                'asgi_invocation_sha256': context.get('invocation'),
                'asgi_context_live': live, **identified, 'output_present': output is not None,
                'sample_complete': True, 'bound_reached': False, 'observer_runtime': self.delivery_runtime}

    def delivery_wrap(self, point, original):
        observer = self
        bracketed = point in BASE_WRAPPED

        def nonce():
            try:
                return observer.route_nonce('output-delivery-call') if observer.active() else None
            except BaseException:
                return None

        def begin():
            if not bracketed:
                return None
            try:
                return nonce() if observer.delivery_tracked() else None
            except BaseException:
                return None

        def emit(args, kwargs, result, phase, call):
            try:
                if not bracketed:
                    if phase == 'RETURN' and result is None and point != 'RequestOutputCollector.put':
                        return  # No output was made or taken.
                    if phase == 'RAISE' and point != 'RequestOutputCollector.put':
                        return  # A raising make or take hands over no output.
                    if not observer.active():
                        return
                elif call is None:
                    return  # An untracked add_request: nothing of it is followed.
                try:
                    row = observer.delivery_snapshot(point, args, kwargs, result, phase, call or '0' * 64)
                except BaseException:
                    row = blank(point, phase, call or '0' * 64, observer.delivery_runtime)
                if row is None:
                    return
                if not bracketed:
                    # One row per call: its own nonce, made only when a row is written.
                    row['call_sha256'] = nonce()
                    if row['call_sha256'] is None:
                        return
                # Hard member cap: the row reaching it is an unavailable sample, then nothing.
                admitted = observer.delivery_ids.admit()
                if admitted is None:
                    return
                if admitted == 'bound':
                    row = blank(point, phase, row['call_sha256'], observer.delivery_runtime, bound_reached=True)
                observer.emit(EVENT, row)
            except BaseException:
                pass  # Observation never replaces native results, errors or cancellation.

        if inspect.iscoroutinefunction(original):
            @functools.wraps(original)
            async def asynchronous(*args, **kwargs):
                call = begin()
                if call is not None:
                    emit(args, kwargs, None, 'CALL', call)
                try:
                    result = await original(*args, **kwargs)
                except BaseException:
                    emit(args, kwargs, None, 'RAISE', call)
                    raise
                emit(args, kwargs, result, 'RETURN', call)
                return result
            return asynchronous

        @functools.wraps(original)
        def synchronous(*args, **kwargs):
            call = begin()
            if call is not None:
                emit(args, kwargs, None, 'CALL', call)
            try:
                result = original(*args, **kwargs)
            except BaseException:
                emit(args, kwargs, None, 'RAISE', call)
                raise
            emit(args, kwargs, result, 'RETURN', call)
            return result
        return synchronous


def points(base):
    table = {module: dict(classes) for module, classes in base.POINTS.items()}
    classes = table.setdefault(MODULE, {})
    for owner, methods in ADDED.items():
        classes[owner] = tuple(dict.fromkeys((*classes.get(owner, ()), *methods)))
    return table


def configure(base):
    """Stack the delivery observer over a private, already configured /8 base."""
    runtime = 'cpython-' + '.'.join(map(str, sys.version_info[:3]))
    if sys.implementation.name != 'cpython' or sys.flags.optimize != 0 or runtime not in RUNTIMES:
        raise ValueError('OUTPUT_DELIVERY_RUNTIME_UNAVAILABLE')
    if MODULE not in base.SOURCE_SHA:
        raise ValueError('OUTPUT_DELIVERY_SOURCE_UNAVAILABLE')
    base.POINTS = points(base)

    class DeliveryObserver(DeliveryObservation, base.Observer):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.delivery_base, self.delivery_runtime = base, runtime
            self.delivery_ids = Identities(self.route_nonce, pid=base.os.getpid)

        def route_scope(self, scope):
            context = super().route_scope(scope)
            try:
                self.delivery_select(scope, context)
            except BaseException:
                pass  # Selection failure only leaves the request untracked (REQ-12 fails closed).
            return context

        def wrap(self, module_name, point, original):
            if module_name == MODULE and point in POINTS:
                inner = super().wrap(module_name, point, original) if point in BASE_WRAPPED else original
                return self.delivery_wrap(point, inner)
            return super().wrap(module_name, point, original)
    base.Observer = DeliveryObserver
    return base
