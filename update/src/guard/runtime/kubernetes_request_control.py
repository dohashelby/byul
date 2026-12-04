"""Closed candidate request sequence over the existing owned SSE-close probe."""
from pathlib import Path
import re
from threading import Lock

from guard.adapters.engine_profiles import supports
from guard.adapters.candidate_recording_files import _context
from guard.models import canonical_json, sha256_hex
from .kubernetes_http import BINDING_PROBE_SHA256, CANDIDATE_REQUEST_PROFILE, KubernetesBindingError, KubernetesHTTP


_CLOSE_ID = 'lif10-disconnect'
_CONTEXT_ASSET_SHA256 = '3d29fe1ff8853e96fe5906caa6d467ceefeb79e0c31901b2dccc47693fcca3ad'
_CONTEXT_ANCHOR = 'def collect(requests: list[dict], timeout: float, *, deadline_guard=None)'
_CLOSE_BEGIN = '                    try:\n                        tracked.shutdown(socket.SHUT_RDWR)'
_CLOSE_END = '                    output.update(client_closed=True, client_close_ms=milliseconds(),'


def _with_close_clock(source):
    """Extend only the fixed request-control probe and retain the reviewed default bytes."""
    root = Path(__file__).parent
    base = (root.parent / 'executors/stream_probe.py').read_text(encoding='utf-8')
    context = (root / 'assets/request_close_clock_v1.py.txt').read_text(encoding='utf-8')
    if (sha256_hex(base.encode()) != BINDING_PROBE_SHA256
            or sha256_hex(context.encode()) != _CONTEXT_ASSET_SHA256
            or source.count(repr(base)) != 1
            or any(base.count(anchor) != 1 for anchor in (_CONTEXT_ANCHOR, _CLOSE_BEGIN, _CLOSE_END))):
        raise KubernetesBindingError()
    before = """                    close_context = _close_clock_context() if request['id'] == 'lif10-disconnect' else None
                    close_started = time.monotonic_ns() if close_context is not None else None
"""
    after = """                    if close_started is not None:
                        close_finished = time.monotonic_ns()
                        context_after = _close_clock_context()
                        if close_context == context_after:
                            output['close_clock'] = {
                                'context_before': close_context, 'context_after': context_after,
                                'close_started_monotonic_ns': close_started, 'close_finished_monotonic_ns': close_finished,
                            }
"""
    body = base.replace(_CONTEXT_ANCHOR, context + '\n\n' + _CONTEXT_ANCHOR)
    body = body.replace(_CLOSE_BEGIN, before + _CLOSE_BEGIN).replace(_CLOSE_END, after + _CLOSE_END)
    return source.replace(repr(base), repr(body))


class KubernetesRequestControlHTTP(KubernetesHTTP):
    def __init__(self, target, env, *, strategy, observe_close_clock=False, **kwargs):
        if (not supports(env.engine.name, env.engine.version, 'request_identity_control_http')
                or type(strategy) is not dict or set(strategy) != {'cases', 'request', 'normal_shape'}
                or type(strategy['cases']) is not tuple or not strategy['cases']
                or len(set(strategy['cases'])) != len(strategy['cases']) or len(strategy['cases']) > 5
                or any(type(case) is not str for case in strategy['cases'])
                or any(not callable(strategy[key]) for key in ('request', 'normal_shape'))):
            raise KubernetesBindingError()
        super().__init__(target, env, profile=CANDIDATE_REQUEST_PROFILE, **kwargs)
        self._observe_close_clock = observe_close_clock is True
        self._close_clock_packet = self._close_receipt = None
        if self._observe_close_clock:
            self.source = _with_close_clock(self.source)
            self.source_sha256 = sha256_hex(self.source.encode())
        self._strategy, self._last_case, self._candidate_token, self._expected_request = strategy, -1, None, None
        self._control_url = target['engine']['trusted_url'].rstrip('/')
        self._procedure_lock = Lock()

    def __call__(self, *args, **kwargs):
        raise KubernetesBindingError()

    def _termination_request(self, request, timeout):
        # Only perform() may submit the adapter's fixed request. All ordinary
        # owned endpoint/body/size/close checks in the parent still apply.
        if self._expected_request is None or timeout > 30 or canonical_json(request) != self._expected_request:
            raise KubernetesBindingError()

    def _call(self, args, **kwargs):
        result = super()._call(args, **kwargs)
        if (self._observe_close_clock and self._expected_request is not None and len(args) > 2
                and args[-2] == self.source and type(result) is list and len(result) == 1):
            row, = result
            if type(row) is dict and row.get('id') == _CLOSE_ID:
                self._close_clock_packet = row.get('close_clock')
        return result

    def perform(self, case, token, timeout=30):
        with self._procedure_lock:
            with self.lock:
                if (type(case) is not str or case not in self._strategy['cases'] or type(token) is not str
                        or re.fullmatch('[0-9a-f]{32}', token) is None):
                    raise KubernetesBindingError()
                index = self._strategy['cases'].index(case)
                if (index <= self._last_case or self._last_case < 0 and index != 0
                        or self._candidate_token is not None and token != self._candidate_token):
                    raise KubernetesBindingError()
                request = self._strategy['request'](case, token, self.api_model, self._control_url)
                self._last_case, self._candidate_token = index, token
                self._expected_request = canonical_json(request)
            try:
                response, = super().__call__('kubernetes-probe', [request], timeout)
            finally:
                self._expected_request = None
            close = case == 'disconnect'
            expected_close = close and any(row.get('id') == request['id'] and row.get('expected_client_close') is True
                                           for row in super().report()['requests'])
            packet = self._close_clock_packet
            if expected_close and request['id'] == _CLOSE_ID and type(packet) is dict:
                names = ('close_started_monotonic_ns', 'close_finished_monotonic_ns')
                before, after = packet.get('context_before'), packet.get('context_after')
                connection = response.get('connection_id')
                if (set(packet) == {*names, 'context_before', 'context_after'} and _context(before)
                        and before == after and all(type(packet[name]) is int for name in names)
                        and 0 <= packet[names[0]] <= packet[names[1]] < 2**63
                        and type(connection) is str and re.fullmatch('[0-9a-f]{24}', connection)):
                    self._close_receipt = {'schema': 'guard-http-client-close-clock/1',
                        'request_id': _CLOSE_ID, 'request_sha256': sha256_hex(canonical_json(request)),
                        'connection_id': connection, 'probe_source_sha256': self.source_sha256, **packet}
            return {'case_id': case, 'outcome': response['outcome'],
                'capture_complete': response.get('capture_complete') is True,
                'binding_verified_before_after': True,
                'expected_client_close': expected_close,
                'normal_shape_verified': False if close else self._strategy['normal_shape'](response, self.api_model),
                'response_body_sha256': response.get('body_sha256')}

    def report(self):
        report = super().report()
        if self._close_receipt is not None:
            result = {**self._close_receipt, 'binding_sha256': report['binding_sha256']}
            report['client_close_clock_receipts'] = [result]
            for row in report['requests']:
                if row['id'] == _CLOSE_ID:
                    row.update(connection_id=result['connection_id'], request_sha256=result['request_sha256'])
        return {**report, 'profile': 'kubernetes-candidate-request-control/1',
                'native_request_lifecycle_verified': False, 'whole_scope_complete': False}
