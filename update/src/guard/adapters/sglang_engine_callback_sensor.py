"""SGLang engine-callback observer for REQ-17 and REQ-18 (profile /1, 2026-12-18 user decision, step 3).

The one-boot campaign keeps SGLang's approved launch unchanged and delivers this observer as the sensor
chain's `engine_callbacks` part, next to the lifecycle overlay (`sglang_lifecycle_campaign_sensor`, /2).
Its rows use the vLLM callback envelope (`callbacks-<pid>.jsonl` under the session's data directory, request
IDs as session-key HMAC digests of the `byul-cb-<32 hex>` tag), so the callback page reader, the trial window
and the session secret stay the vLLM ones.

What is read (release data: `assets/sglang_callback_release_rows.json`, one row per release):

- `mem_cache.common.match_kv_cache` RETURN: the prefix the request adopted (`req.prefix_len`, device tokens).
- `ReqToTokenPool.alloc` RETURN: the KV request row (`req.kv.req_pool_idx`) each request of the batch holds,
  whether it is new in this call, and whether the request itself carries a per-request restriction
  (`sampling_params.logit_bias`, a non-empty dict).
- `ReqToTokenPool.free` CALL: the row a request gives back.
- `ScheduleBatch.prepare_for_extend` RETURN: the batch's requests and rows, and whether the sampler state
  rebuilt for this batch (`sampling_info.logit_bias`) is in use.

The chain does not compose the lifecycle and callback Finders for this release (`sensor_chain.prepared_ownership`
returns None for the /2 lifecycle profile), so this Finder delegates like the lifecycle overlay's own ASGI hook:
it asks the next finders for the spec (the lifecycle checked loader first) and runs its instrument step after
that loader executed the module. It never takes a module away from the lifecycle loader.

Reading only: no property or getter runs (plain instance fields and slot member descriptors), no prompt, token
or output value is read, the engine's own return values and exceptions are unchanged. A module whose bytes or
code do not match the row stays unwrapped and leaves a gap row.
"""
from __future__ import annotations

import atexit
import contextvars
import functools
import hashlib
import importlib.abc
import importlib.metadata
import json
import math
import os
from pathlib import Path
import re
import sys
import threading
import types

from . import vllm_cache_callback as cache
from .vllm_worker_startup_contract import artifact

PROFILE = 'sglang-engine-callback-metadata/1'
# The callback envelope of the vLLM callback sensor (`vllm_engine_callback_sensor.SCHEMA`): GAP rows.
SCHEMA = 'guard-engine-callback-events/1'
# The rows this observer writes for its wrapped points.
OBSERVER_SCHEMA = 'guard-sglang-engine-callback/1'
ROWS_SCHEMA = 'guard-sglang-callback-release-rows/1'
ROWS_FILE = 'sglang_callback_release_rows.json'
ROOT = '/guard-lifecycle/engine-callbacks'
DATA_ROOT = '/guard-lifecycle/data'
DISTRIBUTION = 'sglang'
SETTINGS_KEYS = frozenset({'session', 'secret', 'release'})
# Engine request ids may carry a generated prefix or suffix around this tag (the vLLM callback sensor's own).
TAG = re.compile(r'byul-cb-[0-9a-f]{32}')
# The vLLM callback sensor's file cap (`vllm_engine_callback_sensor.MAX_FILE_BYTES`); the reader's
# truncation check (`engine_sensor.callback_file_limit_reached`) uses that value.
MAX_FILE_BYTES = 64 * 1024 ** 2
# The pinned module files are larger than the common wrapper's default 128 KiB read bound
# (memory_pool.py ~260 KB, schedule_batch.py ~180 KB). The SHA-256 pin still fixes the exact bytes.
MAX_SOURCE_BYTES = 512 * 1024
MAX_REQUESTS = 256
MATCH = 'match_kv_cache'
ALLOC = 'ReqToTokenPool.alloc'
FREE = 'ReqToTokenPool.free'
EXTEND = 'ScheduleBatch.prepare_for_extend'
POINTS = (MATCH, ALLOC, FREE, EXTEND)
# Row budget: the callback page reader assembles at most 4096 rows per read and a REQ-17 part sends 500
# requests. A point writes only the phases listed here; the CALL row of every point but `free` (whose row
# is gone at RETURN) is dropped. A RAISE is always written.
EMITTED = {MATCH: ('RETURN', 'RAISE'), ALLOC: ('RETURN', 'RAISE'), FREE: ('CALL', 'RAISE'),
           EXTEND: ('RETURN', 'RAISE')}
# Points whose entry state is read before the native call (alloc: the rows held before; free: the row given back).
ENTRY_POINTS = frozenset({ALLOC, FREE})
_ROW_KEYS = frozenset({'version', 'commit', 'source_commit', 'pin_status', 'source_sha256', 'targets',
                       'request_carrier', 'slot_unit', 'sampler_state_unit'})
_IDENTIFIER = re.compile(r'[a-z][a-z0-9_]{0,63}')
_ACTIVE = contextvars.ContextVar('guard_sglang_engine_callback_active', default=None)
_LOCAL = threading.local()
_MISSING = object()
_CALLBACKS = None


def _hashed(value, size=64):
    return type(value) is str and len(value) == size and not set(value) - set('0123456789abcdef')


def _carrier(value):
    """The request carrier: the body field that holds the tag and the per-request restriction spelling."""
    if type(value) is not dict or set(value) != {'tag_body_field', 'allowed_token_ids'}:
        return False
    restriction = value['allowed_token_ids']
    return (type(value['tag_body_field']) is str and _IDENTIFIER.fullmatch(value['tag_body_field']) is not None
            and type(restriction) is dict and set(restriction) == {'field', 'bias'}
            and type(restriction['field']) is str and _IDENTIFIER.fullmatch(restriction['field']) is not None
            and restriction['field'] != value['tag_body_field']
            and type(restriction['bias']) in (int, float) and math.isfinite(restriction['bias']))


def validate_rows(document):
    """The closed release rows document: {version: row}. Raises on any other shape."""
    if (type(document) is not dict or set(document) != {'schema', 'profile', 'basis', 'rows'}
            or document['schema'] != ROWS_SCHEMA or document['profile'] != PROFILE
            or type(document['basis']) is not str or type(document['rows']) is not list or not document['rows']):
        raise ValueError('SGLANG_CALLBACK_ROWS_INVALID')
    rows = {}
    for row in document['rows']:
        if (type(row) is not dict or not _ROW_KEYS <= set(row) <= _ROW_KEYS | {'function_review'}
                or type(row['version']) is not str or row['version'] in rows or not _hashed(row['commit'])
                or not _hashed(row['source_commit'], 40) or type(row['pin_status']) is not str
                or type(row['source_sha256']) is not dict or not row['source_sha256']
                or any(type(name) is not str or not name.startswith('sglang.') or not _hashed(value)
                       for name, value in row['source_sha256'].items())
                or type(row['targets']) is not dict or set(row['targets']) != set(row['source_sha256'])
                or any(type(points) is not list or not points or any(point not in POINTS for point in points)
                       for points in row['targets'].values())
                or sorted(point for points in row['targets'].values() for point in points) != sorted(POINTS)
                or not _carrier(row['request_carrier'])
                or any(type(row[key]) is not str or _IDENTIFIER.fullmatch(row[key]) is None
                       for key in ('slot_unit', 'sampler_state_unit'))
                or 'function_review' in row and type(row['function_review']) is not str):
            raise ValueError('SGLANG_CALLBACK_ROWS_INVALID')
        rows[row['version']] = row
    return rows


def release_row(rows, version):
    row = rows.get(version) if type(version) is str else None
    if row is None:
        raise ValueError('SGLANG_CALLBACK_RELEASE_ROW_UNAVAILABLE')
    return row


def rows_path():
    """The rows asset beside this module (the prepared package keeps it under `assets/`)."""
    return Path(__file__).with_name('assets') / ROWS_FILE


def load_rows():
    return validate_rows(json.loads(rows_path().read_bytes()))


def point_modules(row):
    """{point: module} of one release row."""
    return {point: name for name, points in row['targets'].items() for point in points}


def _entry(module, point):
    """(owner, attribute, function) of a module function (`name`) or a class method (`Class.method`)."""
    if '.' in point:
        owner_name, attribute = point.split('.')
        owner = vars(module).get(owner_name)
        if not isinstance(owner, type):
            raise ValueError('CACHE_CALLBACK_ENTRY_UNSUPPORTED')
        value = vars(owner).get(attribute)
    else:
        owner, attribute = module, point
        value = vars(module).get(point)
    if type(value) is not types.FunctionType or value.__globals__ is not vars(module):
        raise ValueError('CACHE_CALLBACK_ENTRY_UNSUPPORTED')
    return owner, attribute, value


def _pool_index(req):
    """(known, KV request row) of a request: the `req_pool_idx` slot of its `ReqKvInfo`, read without a getter."""
    kv = cache.base.attrs(req).get('kv', _MISSING)
    if kv is _MISSING or kv is None:
        return False, None
    value = cache.base.attrs(kv).get('req_pool_idx', _MISSING)
    if value is None:
        return True, None
    value = cache._uint(value) if value is not _MISSING else None
    return (value is not None), value


def _restricted(req):
    """Whether the request itself carries a per-request restriction (a non-empty `logit_bias` dict)."""
    params = cache.base.attrs(req).get('sampling_params')
    if params is None:
        return None
    bias = cache.base.attrs(params).get('logit_bias', _MISSING)
    if bias is _MISSING:
        return None
    return type(bias) is dict and len(bias) > 0


class SglangCallbackObserver(cache.CacheCallbackObserver):
    """The common wrapper base with this release row's targets and pins; module functions supported."""
    schema = OBSERVER_SCHEMA
    profile = PROFILE

    def __init__(self, session, row, *, sink=None, context_provider=None, clock=None):
        super().__init__(session, sink=sink, context_provider=context_provider, clock=clock)
        self.targets = {name: tuple(points) for name, points in row['targets'].items()}
        self.sources = dict(row['source_sha256'])
        self._compiled = {}
        self._source_pins = {}

    def fingerprint(self, value):
        # The vLLM callback sensor's keyed fingerprint (`_Keyed`): the tag inside the engine request id.
        if type(value) is str:
            found = TAG.search(value)
            if found:
                value = found.group()
        return super().fingerprint(value)

    def _emit(self, row):
        """Rows go to the session file only, so a long-running engine never hits an in-memory bound."""
        try:
            self.sink(row)
        except BaseException:
            with self.lock:
                self.gaps.add('CACHE_CALLBACK_SINK_UNAVAILABLE')

    def _codes(self, module):
        """{qualname: code digest} of the module file's exact pinned bytes (re-read and re-hashed every call)."""
        name = vars(module).get('__name__')
        path = vars(module).get('__file__')
        if (name not in self.targets or name not in self.sources or type(path) is not str
                or sys.version_info[:2] != (3, 12) or sys.flags.optimize):
            raise ValueError('CACHE_CALLBACK_SOURCE_UNSUPPORTED')
        pin = self.sources[name]
        raw = artifact(path, pin, limit=MAX_SOURCE_BYTES)
        key = (name, path, pin)
        if key not in self._compiled:
            result = {}

            def visit(code):
                result[code.co_qualname] = cache._digest(code, name)
                for child in code.co_consts:
                    if type(child) is types.CodeType:
                        visit(child)
            visit(compile(raw, path, 'exec', dont_inherit=True, optimize=0))
            self._compiled[key] = result
        return self._compiled[key]

    def wrap(self, module, point):
        """Return the wrapper of one selected point; the caller assigns it (no module or class change here)."""
        name = vars(module).get('__name__')
        if point not in self.targets.get(name, ()):
            raise ValueError('CACHE_CALLBACK_POINT_UNSUPPORTED')
        owner, attribute, original = _entry(module, point)
        expected = self._codes(module).get(point)
        if expected is None or cache._digest(original.__code__, name) != expected:
            raise ValueError('CACHE_CALLBACK_ENTRY_UNSUPPORTED')
        pin = self.sources[name]
        self._source_pins[name] = pin
        phases = EMITTED[point]

        def qualified():
            if os.getpid() != self.pid:
                self.gaps.add('CACHE_CALLBACK_PROCESS_CHANGED')
                return False
            current = vars(owner).get(attribute)
            return (current in (original, wrapped, getattr(wrapped, 'guard_outer', None))
                    and original.__globals__ is vars(module)
                    and cache._digest(original.__code__, name) == expected
                    and self._codes(module).get(point) == expected)

        @functools.wraps(original)
        def wrapped(*args, **kwargs):
            with self.lock:
                self.sequence += 1
                call = self.fingerprint('call:' + str(self.sequence))
            parent = _ACTIVE.get()
            parent = (parent if parent and parent['observer'] is self and parent['pid'] == os.getpid()
                      and parent['thread'] == threading.get_ident() else None)
            started = self._now()
            state, result, before, entry = 'CALL', None, False, {}
            try:
                before = bool(qualified())
                if not before:
                    self.gaps.add('CACHE_CALLBACK_ENTRY_REPLACED')
                elif point in ENTRY_POINTS:
                    entry = self._snapshot(point, args, kwargs)
            except BaseException:
                self.gaps.add('CACHE_CALLBACK_ENTRY_UNAVAILABLE')
            token = _ACTIVE.set({'observer': self, 'pid': os.getpid(), 'thread': threading.get_ident(), 'call': call})
            try:
                common = {'schema': self.schema, 'session_sha256': cache.base.sha(self.session.encode()),
                          'process_sha256': self.process_sha256, 'call_sha256': call,
                          'parent_call_sha256': parent['call'] if parent else None, 'point': point,
                          'source_file_sha256': pin, 'entry_code_sha256': expected,
                          'entry_qualified_before': before, 'runtime_context_injected': self.injected_context,
                          'authenticated_identity_verified': False, 'actual_tensor_consumption_verified': False,
                          'transitive_dependencies_verified': False, 'native_profile_installed': False}
                if 'CALL' in phases:
                    self._emit({**common, 'phase': 'CALL', 'operation_started_ns': started,
                                'operation_finished_ns': started, 'fields': _public(entry)})
                native_started = self._now()
                try:
                    result = original(*args, **kwargs)
                    state = 'RETURN'
                    return result
                except BaseException:
                    state = 'RAISE'
                    raise
                finally:
                    if state in phases:
                        finished = self._now()
                        after, fields = False, {}
                        try:
                            after = bool(qualified())
                            if before and after and state == 'RETURN':
                                fields = self._snapshot(point, args, kwargs, result, True, entry)
                            elif before and not after:
                                self.gaps.add('CACHE_CALLBACK_TERMINAL_ENTRY_REPLACED')
                        except BaseException:
                            self.gaps.add('CACHE_CALLBACK_TERMINAL_UNAVAILABLE')
                        self._emit({**common, 'phase': state, 'entry_qualified_after': after,
                                    'operation_started_ns': started, 'operation_finished_ns': finished,
                                    'native_started_ns': native_started, 'native_finished_ns': finished,
                                    'fields': fields})
            finally:
                _ACTIVE.reset(token)
        return wrapped

    def _snapshot(self, point, args, kwargs, result=None, returned=False, entry=None):
        attrs = cache.base.attrs
        if point == MATCH:
            fields = attrs(args[0] if args else kwargs.get('req'))
            return {'request_sha256': self.fingerprint(fields.get('rid')),
                    'request_cache_salt_sha256': self.fingerprint(fields.get('cache_salt')),
                    'device_prefix_tokens': cache._uint(fields.get('prefix_len')),
                    'host_hit_tokens': cache._uint(fields.get('host_hit_length'))}
        if point == FREE:
            req = args[1] if len(args) > 1 else kwargs.get('req')
            known, slot = _pool_index(req)
            return {'request_sha256': self.fingerprint(attrs(req).get('rid')), 'slot': slot if known else None}
        if point == ALLOC:
            reqs = args[1] if len(args) > 1 else kwargs.get('reqs')
            if type(reqs) is not list or len(reqs) > MAX_REQUESTS:
                self.gaps.add('SGLANG_CALLBACK_BATCH_SHAPE_UNAVAILABLE')
                return {'_prior': None} if not returned else {'native_request_sha256': None, 'assigned': None}
            if not returned:
                return {'_prior': [_pool_index(req) for req in reqs]}
            prior = (entry or {}).get('_prior')
            prior = prior if type(prior) is list and len(prior) == len(reqs) else None
            ids = [self.fingerprint(attrs(req).get('rid')) for req in reqs]
            assigned = []
            for index, req in enumerate(reqs):
                known, slot = _pool_index(req)
                was_known, was = prior[index] if prior is not None else (False, None)
                assigned.append({'request_sha256': ids[index], 'slot': slot if known else None,
                                 'new': (was is None and slot is not None) if known and was_known else None,
                                 'restricted': _restricted(req)})
            return {'native_request_sha256': ids, 'assigned': assigned}
        # ScheduleBatch.prepare_for_extend RETURN: the batch's rows and its rebuilt sampler state.
        batch = attrs(args[0] if args else kwargs.get('self'))
        reqs = batch.get('reqs')
        # Reference only: whether the sampler state rebuilt for this batch carries a bias tensor (never its values).
        info = batch.get('sampling_info')
        bias = attrs(info).get('logit_bias', _MISSING) if info is not None else _MISSING
        in_use = None if bias is _MISSING else bias is not None
        if type(reqs) is not list or len(reqs) > MAX_REQUESTS:
            self.gaps.add('SGLANG_CALLBACK_BATCH_SHAPE_UNAVAILABLE')
            return {'native_request_sha256': None, 'batch': None, 'batch_restriction_in_use': in_use}
        rows = []
        for req in reqs:
            known, slot = _pool_index(req)
            rows.append({'request_sha256': self.fingerprint(attrs(req).get('rid')), 'slot': slot if known else None,
                         'restricted': _restricted(req)})
        return {'native_request_sha256': [row['request_sha256'] for row in rows], 'batch': rows,
                'batch_restriction_in_use': in_use}


def _public(fields):
    """Entry fields without the private values kept for the terminal row."""
    return {key: value for key, value in fields.items() if not key.startswith('_')}


class Sink:
    """The vLLM callback sensor's synchronous session file writer (same name, shape and cap)."""

    def __init__(self, directory):
        self.path = Path(directory) / f'callbacks-{os.getpid()}.jsonl'
        self.size = 0
        self.fd = None
        self.lock = threading.Lock()

    def __call__(self, row):
        raw = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
        with self.lock:
            if self.size + len(raw) > MAX_FILE_BYTES:
                raise ValueError('ENGINE_CALLBACK_FILE_LIMIT')
            if self.fd is None:
                self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            os.write(self.fd, raw)
            self.size += len(raw)


def _gap(sink, code, process_sha256, detail=None):
    try:
        sink({'schema': SCHEMA, 'phase': 'GAP', 'code': code, 'process_sha256': process_sha256,
              'detail_sha256': hashlib.sha256(str(detail).encode()).hexdigest()})
    except Exception:
        pass


class SglangCallbacks:
    """One process's observer and the modules it instruments after their checked load."""

    def __init__(self, session, secret, sink, row, *, context_provider=None, clock=None):
        if type(secret) is not bytes or len(secret) != 32:
            raise ValueError('SGLANG_CALLBACK_SECRET_INVALID')
        self.sink = sink
        self.release = row['version']
        self.observer = SglangCallbackObserver(session, row, sink=sink, context_provider=context_provider, clock=clock)
        self.observer.secret = secret
        self.modules = frozenset(self.observer.targets)

    def instrument(self, module):
        """Validate every point of a module before changing any of them; a mismatch leaves a gap row."""
        name = vars(module).get('__name__') if type(module) is types.ModuleType else None
        if name not in self.modules:
            return False
        try:
            changes = [(_entry(module, point), self.observer.wrap(module, point))
                       for point in self.observer.targets[name]]
        except Exception:
            self.gap('ENGINE_CALLBACK_INSTALL_UNAVAILABLE', name)
            return False
        for (owner, attribute, _), wrapped in changes:
            setattr(owner, attribute, wrapped)
        return True

    def gap(self, code, detail=None):
        _gap(self.sink, code, self.observer.process_sha256, detail)

    def flush_gaps(self):
        for code in sorted(self.observer.gaps):
            self.gap(code)


class _Loader:
    """Runs the spec's own loader (the lifecycle checked loader first), then this part's instrument step."""

    def __init__(self, original, callbacks):
        self.original, self.callbacks = original, callbacks

    def __getattr__(self, name):
        return getattr(self.original, name)

    def create_module(self, spec):
        return self.original.create_module(spec)

    def exec_module(self, module):
        self.original.exec_module(module)
        try:
            self.callbacks.instrument(module)
        except Exception:
            pass  # The engine keeps its own functions; `instrument` records its own gap.


class Finder(importlib.abc.MetaPathFinder):
    """Wraps the loader the next finders return for a claimed module; claims nothing else.

    The same delegation as the lifecycle overlay's `_AsgiFinder`: ask every other finder in order, keep
    the first spec, put this part's loader around its loader. A thread-local guard returns None to a
    finder that asks back for a module this Finder is already resolving.
    """

    def __init__(self, callbacks):
        self.callbacks = callbacks

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in self.callbacks.modules:
            return None
        active = getattr(_LOCAL, 'names', None)
        if active is None:
            active = _LOCAL.names = set()
        if fullname in active:
            return None
        active.add(fullname)
        try:
            for finder in tuple(sys.meta_path):
                find = getattr(finder, 'find_spec', None) if finder is not self else None
                if find is None:
                    continue
                spec = find(fullname, path, target)
                if spec is not None:
                    if spec.loader is not None:
                        spec.loader = _Loader(spec.loader, self.callbacks)
                    return spec
            return None
        finally:
            active.discard(fullname)


def _process_sha256(context_provider):
    try:
        context = (context_provider or cache.base._context)()
        return cache.base.sha(json.dumps(context, sort_keys=True, separators=(',', ':')).encode())
    except Exception:
        return None


def _settings(root):
    settings = json.loads((Path(root) / 'settings.json').read_text(encoding='utf-8'))
    if (type(settings) is not dict or set(settings) != SETTINGS_KEYS
            or not _hashed(settings['session'], 32) or not _hashed(settings['secret'])
            or type(settings['release']) is not str or not settings['release']):
        raise ValueError('SGLANG_CALLBACK_SETTINGS_INVALID')
    return settings


def install(root=ROOT, data_root=DATA_ROOT, *, context_provider=None):
    """Called by the chain's callback bootstrap in every SGLang interpreter; never stops the engine.

    The installed release must be the prepared one and have a row; otherwise one GAP row and no Finder.
    """
    global _CALLBACKS
    if _CALLBACKS is not None:
        return False
    try:
        settings = _settings(root)
        directory = Path(data_root) / settings['session']
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        sink = Sink(directory)
    except Exception:
        return False
    try:
        installed = importlib.metadata.version(DISTRIBUTION)
        if installed != settings['release']:
            raise ValueError('SGLANG_CALLBACK_RELEASE_MISMATCH')
        row = release_row(load_rows(), installed)
        callbacks = SglangCallbacks(settings['session'], bytes.fromhex(settings['secret']), sink, row,
                                    context_provider=context_provider)
    except Exception as error:
        code = str(error) if isinstance(error, ValueError) and re.fullmatch('[A-Z][A-Z0-9_]{2,95}', str(error)) else None
        _gap(sink, code or 'SGLANG_CALLBACK_INSTALL_UNAVAILABLE', _process_sha256(context_provider))
        return False
    _CALLBACKS = callbacks
    sys.meta_path.insert(0, Finder(callbacks))
    atexit.register(callbacks.flush_gaps)
    return True
