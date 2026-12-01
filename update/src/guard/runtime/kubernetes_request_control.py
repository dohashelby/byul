"""Closed candidate request sequence over the existing owned SSE-close probe."""
import re

from guard.adapters.engine_profiles import supports
from guard.models import canonical_json
from .kubernetes_http import KubernetesHTTP, KubernetesBindingError, CANDIDATE_REQUEST_PROFILE


class KubernetesRequestControlHTTP(KubernetesHTTP):
    def __init__(self, target, env, *, strategy, **kwargs):
        if (not supports(env.engine.name, env.engine.version, 'request_identity_control_http')
                or type(strategy) is not dict or set(strategy) != {'cases', 'request', 'normal_shape'}
                or type(strategy['cases']) is not tuple or not strategy['cases']
                or len(set(strategy['cases'])) != len(strategy['cases']) or len(strategy['cases']) > 5
                or any(type(case) is not str for case in strategy['cases'])
                or any(not callable(strategy[key]) for key in ('request', 'normal_shape'))):
            raise KubernetesBindingError()
        super().__init__(target, env, profile=CANDIDATE_REQUEST_PROFILE, **kwargs)
        self._strategy, self._last_case, self._candidate_token, self._expected_request = strategy, -1, None, None
        self._control_url = target['engine']['trusted_url'].rstrip('/')

    def __call__(self, *args, **kwargs):
        raise KubernetesBindingError()

    def _termination_request(self, request, timeout):
        # Only perform() may submit the adapter's fixed request. All ordinary
        # owned endpoint/body/size/close checks in the parent still apply.
        if self._expected_request is None or timeout > 30 or canonical_json(request) != self._expected_request:
            raise KubernetesBindingError()

    def perform(self, case, token, timeout=30):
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
        return {'case_id': case, 'outcome': response['outcome'],
            'capture_complete': response.get('capture_complete') is True,
            'binding_verified_before_after': True,
            'expected_client_close': close and any(row.get('id') == request['id'] and row.get('expected_client_close') is True
                                                   for row in super().report()['requests']),
            'normal_shape_verified': False if close else self._strategy['normal_shape'](response, self.api_model),
            'response_body_sha256': response.get('body_sha256')}

    def report(self):
        return {**super().report(), 'profile': 'kubernetes-candidate-request-control/1',
                'native_request_lifecycle_verified': False, 'whole_scope_complete': False}
