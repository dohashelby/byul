"""Stdlib-only selected SGLang Gateway append trace; no Runtime modification.

Observe existing normal appends only. No request, store operation, write,
credential or issuer is created by this observer. Separate receipt authority
and physical storage effect remain unverified.
"""
import hashlib
import inspect
import json
from pathlib import Path
import re
import sys
import threading
import time
import types

SOURCE_PINS = {'serving_runtime.gateway.request_records': 'e119eeea2d7eeeff833e420ec5f02bfa22a549cc7694bf45fc5f0fff576f3c70',
    'serving_runtime.observation.store': '1ae1d93276bc663e5e541bb52c1483e08e3f4680733206866805359ea17ed781'}
# Reviewed exact byte pairs only. Never normalize installed bytes to match.
SOURCE_VARIANTS={'reviewed_lf':SOURCE_PINS,'reviewed_main_crlf':{
    'serving_runtime.gateway.request_records':'2c2d35af9154f0f9a9763d38c40f3373df9e88a02025521d1961967b1374e99c',
    'serving_runtime.observation.store':'e19e1a0f472da1d5a96b6ec9e7932469e6e82873266eb77e5bae3fb43f7360bf'}}


def digest(raw): return hashlib.sha256(raw).hexdigest()
def canonical(value): return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
def _hash(value): return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


class GatewayAppendObserver:
    def __init__(self, writer, *, scope_sha256, version, context, window_ns, base, helpers):
        if (not _hash(scope_sha256) or type(version) is not str or version not in {'0.5.22', '0.5.23'} or not helpers.valid_context(context)
                or type(window_ns) is not list or len(window_ns) != 2
                or any(type(v) is not int or v < 0 for v in window_ns)
                or not 0 < window_ns[1] - window_ns[0] <= 600 * 10**9
                or not window_ns[0] <= time.monotonic_ns() <= window_ns[1]
                or base._context() != context):
            raise ValueError('C_GATEWAY_APPEND_CURRENT_SELECTION_REQUIRED')
        self.modules = {}; self.codes = {}; self.functions = {};self.source_pins={}
        for name, pin in SOURCE_PINS.items():
            module = sys.modules.get(name)
            if type(module) is not types.ModuleType: raise ValueError('C_GATEWAY_APPEND_MODULE_NOT_LOADED')
            path = Path(module.__file__)
            if any(p.is_symlink() for p in (path, *path.parents)) or not 0 < path.stat().st_size <= 262144:
                raise ValueError('C_GATEWAY_APPEND_SOURCE_UNVERIFIED')
            with path.open('rb') as stream: raw = stream.read(262145)
            actual_pin=digest(raw)
            if actual_pin not in {variant[name] for variant in SOURCE_VARIANTS.values()}:raise ValueError('C_GATEWAY_APPEND_SOURCE_CHANGED')
            self.source_pins[name]=actual_pin
            cls_name = 'RequestRecords' if name.endswith('request_records') else 'JsonlStore'
            cls = vars(module).get(cls_name); obj = writer if cls_name == 'RequestRecords' else vars(writer).get('store')
            if type(obj) is not cls or type(cls) is not type: raise ValueError('C_GATEWAY_APPEND_SELECTED_INSTANCE_REQUIRED')
            fn = vars(cls).get('append'); loaded = compile(raw, str(path), 'exec', dont_inherit=True, optimize=0)
            expected = helpers._child(loaded, cls_name + '.append')
            if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(module)
                    or expected is None or base.code_digest(fn.__code__) != base.code_digest(expected)):
                raise ValueError('C_GATEWAY_APPEND_LOADED_CODE_CHANGED')
            self.modules[name] = module; self.functions[cls_name] = fn; self.codes[cls_name] = fn.__code__
        if self.source_pins not in SOURCE_VARIANTS.values():raise ValueError('C_GATEWAY_APPEND_SOURCE_COMBINATION_UNREVIEWED')
        if vars(writer).get('_backend_kind') != 'sglang': raise ValueError('C_GATEWAY_APPEND_SGLANG_INSTANCE_REQUIRED')
        self.writer, self.store = writer, vars(writer)['store']; self.base = base; self.context = dict(context)
        self.scope_sha256, self.version, self.window_ns = scope_sha256, version, list(window_ns)
        self.active = {}; self.events = []; self.calls = self.returns = self.losses = 0
        self.child_calls = self.child_returns = 0
        self.installation_state = 'NOT_STARTED'
        self.started = False; self.tool = 5; self.name = 'sglang-owned-append-' + scope_sha256[:16]

    def start(self):
        m = getattr(sys, 'monitoring', None)
        if sys.version_info[:2] != (3, 12) or m is None:
            self.installation_state='ABI_UNAVAILABLE';return False
        if not self.window_ns[0]<=time.monotonic_ns()<=self.window_ns[1] or self.base._context()!=self.context:
            self.installation_state='WINDOW_OR_CONTEXT_NOT_CURRENT';return False
        if m.get_tool(self.tool) is not None:
            self.installation_state='TOOL_BUSY';return False
        self.m = m; m.use_tool_id(self.tool, self.name)
        try:
            m.register_callback(self.tool, m.events.PY_START, lambda c, o: self._event('CALL', c))
            m.register_callback(self.tool, m.events.PY_RETURN, lambda c, o, v: self._event('RETURN', c, v))
            for code in self.codes.values(): m.set_local_events(self.tool, code, m.events.PY_START | m.events.PY_RETURN)
            self.started = True; self.installation_state='STARTED';return True
        except BaseException: self._detach(); raise

    def _detach(self):
        if self.m.get_tool(self.tool) == self.name:
            for code in self.codes.values(): self.m.set_local_events(self.tool, code, 0)
            for event in (self.m.events.PY_START, self.m.events.PY_RETURN):
                self.m.register_callback(self.tool, event, None)
            self.m.free_tool_id(self.tool)

    def _event(self, phase, code, value=None):
        if not self.started or code not in self.codes.values(): return
        frame = inspect.currentframe(); cursor = frame.f_back; target = None
        try:
            for _ in range(4):
                if cursor is None: break
                if cursor.f_code is code: target = cursor; break
                cursor = cursor.f_back
            if target is None: return
            local = target.f_locals; owner = local.get('self'); thread = threading.get_ident()
            if owner is not (self.writer if code is self.codes['RequestRecords'] else self.store): return
            now = time.monotonic_ns()
            if self.base._context() != self.context or not self.window_ns[0] <= now <= self.window_ns[1]: raise ValueError()
            record = local.get('record'); entry = self.active.get(thread)
            if code is self.codes['RequestRecords']:
                if phase == 'CALL':
                    if type(record) is not dict or record.get('route') != 'POST /v1/chat/completions': return
                    if (entry is not None or self.calls >= 2 or record.get('phase') not in {'started', 'final'}
                            or type(record.get('request_id')) is not str or re.fullmatch('[0-9a-f]{32}', record['request_id']) is None): raise ValueError()
                    self.calls += 1; self.active[thread] = {'record_id': id(record), 'record_phase': record['phase'],
                        'request_sha256': digest(record['request_id'].encode()), 'started_ns': now,
                        'line_sha256': None, 'child_closed': False}; return
                if entry is None: return
                if phase != 'RETURN' or type(value) is not bool: raise ValueError()
                self.returns += 1
                self.events.append({k: v for k, v in entry.items() if k != 'record_id'} | {
                    'finished_ns': now, 'wall_time_ns': time.time_ns(), 'append_returned_true': value})
                del self.active[thread]
            elif entry is not None and id(record) == entry['record_id']:
                if phase == 'CALL': self.child_calls += 1
                else:
                    encoded = local.get('encoded')
                    if (value is not None or type(encoded) is not bytes or not 0 < len(encoded) <= 262144
                            or not encoded.endswith(b'\n') or encoded.count(b'\n') != 1 or entry['child_closed']): raise ValueError()
                    self.child_returns += 1; entry.update(line_sha256=digest(encoded[:-1]), child_closed=True)
        except BaseException: self.losses += 1
        finally: del frame, cursor, target

    def stop(self):
        if self.started: self._detach(); self.started = False;self.installation_state='DETACHED'
        unchanged = (self.base._context() == self.context and all(
            vars(vars(self.modules[name])[cls]).get('append') is self.functions[cls]
            for name, cls in [('serving_runtime.gateway.request_records', 'RequestRecords'), ('serving_runtime.observation.store', 'JsonlStore')]))
        source_files_unchanged=True
        for name,pin in self.source_pins.items():
            try:
                path=Path(self.modules[name].__file__)
                if any(p.is_symlink() for p in (path,*path.parents)) or not 0<path.stat().st_size<=262144:
                    source_files_unchanged=False;continue
                with path.open('rb') as stream:raw=stream.read(262145)
                source_files_unchanged=source_files_unchanged and digest(raw)==pin
            except (OSError,ValueError):source_files_unchanged=False
        return {'schema': 'guard-sglang-gateway-append-witness/1', 'scope_sha256': self.scope_sha256,
            'version': self.version, 'context': self.context, 'source_pins': dict(self.source_pins),
            'observer_source_sha256': digest(Path(__file__).read_bytes()), 'window_ns': self.window_ns,
            'calls': self.calls, 'returns': self.returns, 'open_calls': len(self.active), 'metadata_losses': self.losses,
            'child_calls': self.child_calls, 'child_returns': self.child_returns, 'installation_state':self.installation_state,
            'unwind_channel_observed':False,
            'loaded_functions_unchanged': unchanged, 'source_files_unchanged':source_files_unchanged,'events': self.events,
            'actual_producer_authenticated': False, 'independent_sink_verified': False,
            'physical_storage_effect_verified': False, 'whole_check_verified': False}


def join_gateway_append_witness(packet, gateway_review, *, scope):
    """Line trace correlation only; no capability issuance or verdict change."""
    from .gateway_auth_monitor import valid_context
    from ..obs11_notice_contract import scope_digest
    fields={'schema','scope_sha256','version','context','source_pins','observer_source_sha256','window_ns',
        'calls','returns','open_calls','metadata_losses','child_calls','child_returns','installation_state','unwind_channel_observed',
        'loaded_functions_unchanged','source_files_unchanged','events','actual_producer_authenticated','independent_sink_verified',
        'physical_storage_effect_verified','whole_check_verified'}
    if (type(packet) is not dict or set(packet)!=fields or not valid_context(packet['context'])
            or packet['scope_sha256']!=scope_digest(scope) or packet['version']!=scope['version']
            or type(packet['window_ns']) is not list or len(packet['window_ns'])!=2
            or any(type(v) is not int or v<0 for v in packet['window_ns'])
            or not 0<packet['window_ns'][1]-packet['window_ns'][0]<=600*10**9
            or any(type(packet[k]) is not int or not 0<=packet[k]<=4 for k in
                ('calls','returns','open_calls','child_calls','child_returns'))
            or packet['unwind_channel_observed'] is not False
            or packet['installation_state'] not in {'NOT_STARTED','ABI_UNAVAILABLE','WINDOW_OR_CONTEXT_NOT_CURRENT','TOOL_BUSY','STARTED','DETACHED'}
            or type(packet['metadata_losses']) is not int or packet['metadata_losses']<0
            or type(packet['loaded_functions_unchanged']) is not bool or type(packet['source_files_unchanged']) is not bool
            or type(packet['events']) is not list or len(packet['events'])!=packet['returns']):
        raise ValueError('C_GATEWAY_APPEND_WITNESS_STRUCTURE_CHANGED')
    for event in packet['events']:
        if (type(event) is not dict or set(event)!={'record_phase','request_sha256','started_ns','line_sha256',
                'child_closed','finished_ns','wall_time_ns','append_returned_true'}
                or event['record_phase'] not in {'started','final'} or not _hash(event['request_sha256'])
                or event['line_sha256'] is not None and not _hash(event['line_sha256'])
                or type(event['child_closed']) is not bool or event['child_closed']!=(event['line_sha256'] is not None)
                or type(event['append_returned_true']) is not bool
                or any(type(event[k]) is not int or event[k]<0 for k in ('started_ns','finished_ns','wall_time_ns'))
                or not packet['window_ns'][0]<=event['started_ns']<=event['finished_ns']<=packet['window_ns'][1]):
            raise ValueError('C_GATEWAY_APPEND_WITNESS_EVENT_CHANGED')
    if (type(packet) is not dict or packet.get('schema') != 'guard-sglang-gateway-append-witness/1'
            or packet.get('source_pins') not in SOURCE_VARIANTS.values()
            or packet.get('observer_source_sha256') != digest(Path(__file__).read_bytes())
            or gateway_review.get('schema') != 'guard-obs11-gateway-policy-result-review/1'
            or packet.get('scope_sha256') != gateway_review.get('scope_sha256')
            or any(packet.get(k) is not False for k in ('actual_producer_authenticated', 'independent_sink_verified',
                'physical_storage_effect_verified', 'whole_check_verified'))):
        raise ValueError('C_GATEWAY_APPEND_WITNESS_SCOPE_CHANGED')
    expected = {'started': gateway_review['attempt']['started_line_sha256'], 'final': gateway_review['attempt']['final_line_sha256']}
    events = packet.get('events'); counts = ('calls', 'returns', 'child_calls', 'child_returns')
    matched = (all(type(packet.get(k)) is int and packet[k] == 2 for k in counts)
        and all(type(packet.get(k)) is int and packet[k] == 0 for k in ('open_calls', 'metadata_losses'))
        and packet['installation_state']=='DETACHED'
        and packet.get('loaded_functions_unchanged') is True and packet['source_files_unchanged'] is True and type(events) is list and len(events) == 2
        and [e.get('record_phase') for e in events if type(e) is dict] == ['started', 'final']
        and all(e.get('child_closed') is True and e.get('append_returned_true') is True
            and e.get('request_sha256') == gateway_review['request_sha256']
            and e.get('line_sha256') == expected[e['record_phase']] for e in events))
    return {'schema': 'guard-sglang-gateway-append-line-review/1', 'scope_sha256': packet['scope_sha256'],
        'native_append_trace_matches_selected_gateway_lines': bool(matched),
        'actual_producer_authenticated': False, 'independent_sink_verified': False,
        'physical_storage_effect_verified': False, 'whole_check_verified': False}


def recipe_files():
    from .gateway_record_originals import recipe_files as consumer
    from .role_probe_execution import observed_role_route_recipe_files
    return consumer()|observed_role_route_recipe_files()|{Path(__file__)}
