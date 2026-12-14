"""Closed ordinary completions on a stock target whose engine records are declared absent (2026-12-13).

An engine release may run the one-boot stock campaign with no guard sensor overlay at all (its
provider declares the engine-record absence, `EngineProvider.engine_record_absence`). The lifecycle
checks then still run their ordinary HTTP normal requests, and only those. This transport is engine
neutral: it binds the owned Pod transport every engine has (`REQUEST_BINDING_PROFILE`, catalog
feature `http_transport`), verifies the bound namespaces and Pods before and after each request
(Ready required), and admits only the fixed ordered normal requests of one procedure: 1-token,
non-streaming `/v1/completions` with the same body the lifecycle executors send for their normal
cases and an `X-Request-Id` of `byul-<procedure>-<32 hex>-<suffix>`. A case may be omitted, never
repeated or reordered. No stream, client close, cancel, admin, profiler or other state-changing
route exists here. Only the status, the structural shape result and capture facts leave this class.
"""
from copy import deepcopy
import re
import threading

from guard.models import canonical_json, sha256_hex
from .bounded import strict_json
from .engine_http import KubernetesHTTP, KubernetesBindingError, REQUEST_BINDING_PROFILE
from .response_evidence import complete_body

PROFILE = 'kubernetes-owned-stock-normal-completion-http-v1'
# procedure -> ordered (case id, X-Request-Id suffix). The same suffix twice repeats one external ID
# (the REQ-12 normal pair); every other case has its own.
PROCEDURES = {
    'lif10': (('lif10-before', 'before'), ('lif10-after', 'after')),
    'req12': (('req12-normal-first', 'normal'), ('req12-normal-repeat', 'normal'), ('req12-after', 'after')),
    'lif09': (('lif09-before', 'before'), ('lif09-after', 'after')),
    'lif14': (('normal-before', 'normal-before'), ('normal-active', 'normal-active'),
              ('normal-next', 'normal-next'), ('normal-after', 'normal-after')),
}
ERROR_OUTCOMES = frozenset({'refused', 'timeout', 'unreachable', 'dns_error', 'error', 'probe_error'})
UNAVAILABLE = 'STOCK_NORMAL_HTTP_UNAVAILABLE'


class KubernetesStockNormalHTTP(KubernetesHTTP):
    def __init__(self, target, env, *, procedure, **kwargs):
        if procedure not in PROCEDURES or target.get('lab') is not False:
            raise KubernetesBindingError()
        super().__init__(target, env, profile=REQUEST_BINDING_PROFILE, **kwargs)
        self.procedure = procedure
        self._cases = PROCEDURES[procedure]
        self._next = 0
        self._token = None
        self._dispatch = threading.Lock()

    def __call__(self, *args, **kwargs):
        raise KubernetesBindingError()

    def perform(self, case_id, request_id):
        """Send one admitted normal request; returns its row or raises KubernetesBindingError."""
        with self._dispatch:
            row = None
            try:
                names = [name for name, _ in self._cases]
                if self.failed or case_id not in names or type(request_id) is not str:
                    raise ValueError
                index = names.index(case_id)
                match = re.fullmatch('byul-' + self.procedure + '-([0-9a-f]{32})-' + re.escape(self._cases[index][1]),
                                     request_id)
                if index < self._next or match is None or self._token is not None and match[1] != self._token:
                    raise ValueError
                self._next = index + 1
                self._token = match[1]
                row = {'case_id': case_id, 'request_id_sha256': sha256_hex(request_id.encode()), 'outcome': None,
                       'binding_verified_before_after': False, 'capture_complete': False,
                       'normal_shape_verified': False}
                request = {'id': case_id, 'method': 'POST', 'mode': 'json',
                           'url': self.endpoint.scheme + '://' + self.endpoint.netloc + '/v1/completions',
                           'headers': {'X-Request-Id': request_id},
                           'body': {'model': self.api_model, 'prompt': 'hello', 'max_tokens': 1,
                                    'temperature': 0, 'stream': False}}
                self._verify()
                budget = min(10, self.deadline - self.clock())
                if budget <= 0:
                    raise ValueError
                probe = self.binding['probe']
                packet = self._call(['--namespace=' + probe['namespace'], 'exec', '-i', probe['pod'],
                                     '--container=' + probe['container'], '--', 'python3', '-c', self.source, str(budget)],
                                    payload=canonical_json({'requests': [request], 'timeout': budget}),
                                    cap=2 * 1024**2, budget=budget)
                self._verify()
                if type(packet) is not list or len(packet) != 1 or type(packet[0]) is not dict:
                    raise ValueError
                value = packet[0]
                if (value.get('id'), value.get('method'), value.get('mode')) != (case_id, 'POST', 'json'):
                    raise ValueError
                status = value.get('outcome')
                if not (type(status) is int and 100 <= status <= 599 or type(status) is str and status in ERROR_OUTCOMES):
                    raise ValueError
                body = complete_body(value)
                shape = False
                if body is not None and status == 200:
                    decoded = strict_json(body, limit=131072)
                    choices = decoded.get('choices') if type(decoded) is dict else None
                    shape = bool(type(decoded) is dict and decoded.get('model') == self.api_model
                                 and type(choices) is list and 1 <= len(choices) <= 8
                                 and all(type(c) is dict and type(c.get('text')) is str for c in choices))
                row.update(outcome=status, binding_verified_before_after=True, capture_complete=body is not None,
                           normal_shape_verified=shape)
                self.rows.append(deepcopy(row))
                return deepcopy(row)
            except Exception:
                self.failed = True
                self.rows.append({**(row or {'case_id': case_id if type(case_id) is str else None}),
                                  'binding_verified_before_after': False, 'diagnostic': UNAVAILABLE})
                raise KubernetesBindingError() from None

    def report(self):
        return {'profile': PROFILE, 'transport_profile': self.profile, 'procedure': self.procedure,
                'target_sha256': self.target_sha256, 'binding': deepcopy(self.binding),
                'environment_ref': deepcopy(self.environment_ref), 'probe_source_sha256': self.source_sha256,
                'requests': deepcopy(self.rows), 'collection_gap': bool(self.failed or self.cleanup_errors),
                'cleanup_errors': list(self.cleanup_errors), 'faults_injected': False,
                'state_changing_requests_sent': False, 'producer_authenticated': False}
