"""Closed seven-case body-ID procedure; existing native log transport unchanged."""
import re
import threading

from guard.models import canonical_json
from .kubernetes_http import KubernetesHTTP, KubernetesBindingError, LOG_INTEGRITY_PROFILE

CASES = ('before', 'multiline', 'cr', 'crlf', 'reserved', 'html', 'after')


class KubernetesCandidateLogHTTP(KubernetesHTTP):
    def __init__(self, target, env, *, strategy, **kwargs):
        if (type(strategy) is not dict or set(strategy) != {'cases', 'request', 'response'}
                or type(strategy['cases']) is not tuple or len(strategy['cases']) != 7
                or any(type(case) is not str for case in strategy['cases'])
                or strategy['cases'] != CASES
                or any(not callable(strategy[k]) for k in ('request', 'response'))):
            raise KubernetesBindingError()
        super().__init__(target, env, profile=LOG_INTEGRITY_PROFILE, **kwargs)
        self._strategy, self._index, self._token, self._expected = strategy, -1, None, None
        self._procedure_lock = threading.Lock()
        self._control_url = target['engine']['trusted_url'].rstrip('/')

    def __call__(self, *args, **kwargs):
        raise KubernetesBindingError()

    def _log_integrity_request(self, request):
        if self._expected is None or canonical_json(request) != self._expected:
            raise KubernetesBindingError()

    def perform(self, case, token, timeout=30):
        with self._procedure_lock:
            if (type(case) is not str or case not in self._strategy['cases']
                    or type(token) is not str or re.fullmatch('[0-9a-f]{32}', token) is None
                    or type(timeout) not in (int, float) or not 0 < timeout <= 30):
                raise KubernetesBindingError()
            index = self._strategy['cases'].index(case)
            if index != self._index + 1 or self._token is not None and token != self._token:
                raise KubernetesBindingError()
            request = self._strategy['request'](case, token, self.api_model, self._control_url)
            self._index, self._token, self._expected = index, token, canonical_json(request)
            try:
                response, = super().__call__('kubernetes-probe', [request], timeout)
            finally:
                self._expected = None
            return {'case_id': case, 'outcome': response['outcome'],
                'capture_complete': response.get('capture_complete') is True,
                'binding_verified_before_after': True,
                **self._strategy['response'](response, self.api_model, case, token)}
