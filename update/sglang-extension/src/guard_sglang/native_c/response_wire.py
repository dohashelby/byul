"""Observe the existing bounded probe runner without changing one request/result.

No sender, retry, actor issuer or native execution is created here. Originals
remain transient; stored receipt hashes use the original probe UTF-8 domain,
which is explicitly distinct from undecoded socket bytes.
"""
import hashlib
import hmac
import os
import re
import time
from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json, capture_pipes
from guard.runtime.kubernetes_http import PROBE_SOURCE_SHA256, KubernetesHTTP, RESPONSE_CONTENT_PROFILE
from guard.executors.content_common import leaves, marker_fields
from guard.executors.response_content import OPTION_FIELDS
from .response_execution import OwnedResponseContentExecutor

ARTIFACT = 'sglang-response-wire-receipts.json'
MONITOR = 'sglang-response-gateway-preparation-monitor.json'
SOURCE_SHA256 = PROBE_SOURCE_SHA256


class ResponseReceiptRunner:
    def __init__(self, runner, prepared, urls, *, probe_source, gateway_source=None):
        if not callable(runner) or type(urls) is not dict or set(urls) != {x['target'] for x in prepared['cases']}:
            raise ValueError('C_RESPONSE_WIRE_RUNNER_SCOPE_REQUIRED')
        self.runner, self.prepared, self.urls = runner, deepcopy(prepared), dict(urls)
        self.probe_source = probe_source
        self.gateway_source = gateway_source
        self.rows = []; self.loss = 0; self.started = time.monotonic_ns(); self.pid = os.getpid()
        self._key = os.urandom(32); self._baselines = {}
        self._gateway_binding = None

    def bind_gateway(self,binding):
        from .response_gateway_execution import ResponseGatewayBinding
        from .response_header_execution import ResponseHeaderBinding
        if type(binding) not in (ResponseGatewayBinding,ResponseHeaderBinding):
            raise ValueError('C_RESPONSE_WIRE_GATEWAY_BINDING_TYPE')
        if self.rows or self._gateway_binding is not None:
            raise ValueError('C_RESPONSE_WIRE_GATEWAY_BINDING_USED')
        if binding.preparation_sha256!=sha256_hex(canonical_json(self.prepared)):
            raise ValueError('C_RESPONSE_WIRE_GATEWAY_BINDING_HASH')
        self._gateway_binding=binding

    def __call__(self, argv, **kwargs):
        begin = time.monotonic_ns()
        # Preserve actual return object, exception, timeout and original inputs.
        result = self.runner(argv, **kwargs)
        end = time.monotonic_ns()
        if type(argv) not in (list, tuple) or 'input_bytes' not in kwargs:
            return result
        wrapped = self._gateway_binding is not None and self._gateway_binding.program in argv
        gateway = self.gateway_source is not None and self.gateway_source in argv
        if self.probe_source not in argv and not wrapped and not gateway:
            return result
        try:
            spec = strict_json(kwargs['input_bytes'], limit=262144)
            raw = result.get('stdout_bytes')
            if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024**2:
                raise ValueError
            responses = strict_json(raw, limit=2 * 1024**2)
            requests = spec['requests']
            if type(requests) is not list or type(responses) is not list or len(requests) != len(responses) or len(requests) != 1:
                raise ValueError
            request, response = requests[0], responses[0]
            if type(request) is not dict or type(response) is not dict or request.get('id') != response.get('id'):
                raise ValueError
            targets = [name for name, url in self.urls.items() if request.get('url') == url + self.prepared['endpoint']]
            if len(targets) != 1 or {'target': targets[0], 'case': request['id']} not in self.prepared['cases']:
                raise ValueError
            if self._gateway_binding is not None and (targets[0]=='gateway')!=wrapped:
                raise ValueError('C_RESPONSE_WIRE_GATEWAY_PROGRAM_CHANGED')
            if self.gateway_source is not None and (targets[0] == 'gateway') != gateway:
                raise ValueError('C_RESPONSE_WIRE_GATEWAY_PROGRAM_CHANGED')
            if len(self.rows) >= 64 or any(r['target'] == targets[0] and r['case'] == request['id'] for r in self.rows):
                raise ValueError
            self.rows.append(self._receipt(targets[0], request, response, result, begin, end))
            if wrapped:self._gateway_binding.record_response(request,response,self.rows[-1])
        except Exception:
            self.loss += 1  # never log an arbitrary error or change the result
        return result

    def _receipt(self, target, request, response, result, begin, end):
        body = response.get('body'); payload = None
        try:
            if type(body) is str and len(body.encode()) <= 128 * 1024:
                payload = strict_json(body.encode(), limit=128 * 1024)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            pass
        fields = leaves(payload) if type(payload) is dict else {}
        option = request['id'][7:] if request['id'].startswith('option:') else None
        status = response.get('outcome')
        if not (type(status) is int and 100 <= status <= 599 or type(status) is str
                and status in {'timeout','refused','unreachable','dns_error','error'}):
            status = None
        gateway_error_code = None
        if target == 'gateway' and type(status) is int and status >= 400 and type(payload) is dict:
            error = payload.get('error')
            code = error.get('code') if type(error) is dict else None
            if type(code) is str and re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', code):
                gateway_error_code = code
        returned = False
        if option and status == 200:
            names = OPTION_FIELDS.get(option, set())
            returned = any('["' not in path and any(part in names for part in path.replace('[]', '').split('.'))
                and any(value is not None for value in values) for path, values in fields.items())
        generated = [value for path, values in fields.items() if path in {'choices[].text', 'choices[].message.content'}
                     for value in values if type(value) is str]
        generated_hmac = hmac.new(self._key, b'generated-values\0' + canonical_json(generated), hashlib.sha256).hexdigest()
        if request['id'] in {'normal', 'private_system'} and status == 200:
            self._baselines[target] = generated_hmac
        if option == 'echo' and status == 200 and type(payload) is dict:
            request_body = request.get('body', {})
            own = request_body.get('prompt')
            if own is None and type(request_body.get('messages')) is list and request_body['messages']:
                own = request_body['messages'][-1].get('content')
            returned = bool(type(own) is str and marker_fields(payload, own) and generated_hmac != self._baselines.get(target))
        encoded = body.encode() if type(body) is str else None
        flags = result.get('capture') if type(result.get('capture')) is dict else {}
        return {'target': target, 'case': request['id'],
            'request_fixture_sha256': sha256_hex(canonical_json(request.get('body'))),
            'outcome': status, 'probe_body_utf8_sha256': sha256_hex(encoded) if encoded is not None else None,
            'gateway_error_code': gateway_error_code,
            'probe_body_utf8_bytes': len(encoded) if encoded is not None else None,
            'reported_body_bytes': response.get('body_bytes') if type(response.get('body_bytes')) is int else None,
            'json_object_observed': type(payload) is dict,
            'field_path_sha256': sorted(sha256_hex(path.encode()) for path in fields),
            'option': option, 'option_field_effect_observed': returned,
            'option_outcome': ('NOT_OPTION' if option is None else 'FIELD_EFFECT_OBSERVED' if returned else
                'HTTP_SAFE_REJECTION_ONLY' if status in {400, 413, 422} else 'NO_VISIBLE_EFFECT' if status == 200 else 'UNCONFIRMED_RESPONSE'),
            'controller_read_interval_ns': [begin, end],
            'runner_complete_claim': flags.get('complete') is True and type(result.get('returncode')) is int and result['returncode'] == 0,
            'probe_source_sha256': SOURCE_SHA256}

    def seal(self):
        return {'schema': 'guard-sglang-response-wire-receipts/1', 'preparation_sha256': sha256_hex(canonical_json(self.prepared)),
            'attempt_id': self.prepared['attempt_id'], 'source_sha256': SOURCE_SHA256,
            'started_ns': self.started, 'finished_ns': time.monotonic_ns(), 'controller_pid': self.pid,
            'rows': deepcopy(self.rows), 'metadata_failures': self.loss,
            'preparation_changed': bool(getattr(self, 'preparation_changed', False)),
            'preparation_calls': int(getattr(self, 'preparation_calls', 0)),
            'preparation_diverged': bool(getattr(self, 'preparation_diverged', False)),
            'hash_domain': 'UTF8_REENCODED_ORIGINAL_PROBE_BODY', 'undecoded_socket_bytes_verified': False,
            'actual_client_process_identity_verified': False, 'actual_actor_authority_verified': False,
            'native_option_consumption_verified': False, 'independent_clock_calibration_verified': False,
            'whole_check_verified': False}


class ObservedResponseContentExecutor(OwnedResponseContentExecutor):
    version = '0.2.0+sglang-observed-original-probe'

    def __init__(self, config, *, runner=None, environ=None):
        super().__init__(config, runner=runner, environ=environ)
        self._used = False

    def run(self, check, env, values, adapter, workdir):
        if self._used:
            raise ValueError('C_RESPONSE_WIRE_ATTEMPT_ALREADY_USED')
        parent, _, target, prepared, _ = self.prepare(check, env, values)
        urls = {'engine': target['engine']['trusted_url']}
        binding = getattr(self, '_response_gateway_binding', None)
        header_binding = getattr(self, '_response_header_binding', None)
        if binding is not None and header_binding is not None:
            raise ValueError('C_RESPONSE_GATEWAY_OBSERVER_SELECTION_AMBIGUOUS')
        binding = binding or header_binding
        gateway_source = None
        if 'gateway' in values['required_targets']:
            from guard.executors.kubernetes_response_content import route_target_bytes

            route = strict_json(route_target_bytes(self.config['upstream']['route_target']), limit=262144)
            urls['gateway'] = route['gateway']['url']
            if binding is None:
                _, transport = parent._gateway_transport(target, env, bounded=True)
                gateway_source = transport.source
        urls = {name: urls[name] for name in values['required_targets']}
        probe = KubernetesHTTP(target, env, profile=RESPONSE_CONTENT_PROFILE, runner=self.runner,
            duration=self.config['upstream'].get('max_duration_seconds', 120),
            binary=self.config['upstream'].get('kubectl_binary', 'kubectl'))
        # The Gateway binding hashed its own preparation document. Use that
        # exact document for the wire receipts so one execution cannot compare
        # two different documents (each prepare() call builds its own dict).
        self._preparation_diverged = False
        bound_preparation = getattr(binding, 'preparation', None)
        if binding is not None and bound_preparation is not None:
            self._preparation_diverged = sha256_hex(canonical_json(prepared)) != binding.preparation_sha256
            prepared = bound_preparation
        recorder = ResponseReceiptRunner(self.runner or capture_pipes, prepared, urls,
                                         probe_source=probe.source, gateway_source=gateway_source)
        if binding is not None:recorder.bind_gateway(binding)
        recorder.preparation_diverged = getattr(self, '_preparation_diverged', False)
        recorder.preparation_changed = bool(getattr(binding, 'preparation_changed', False))
        recorder.preparation_calls = int(getattr(binding, 'preparation_calls', 0))
        self._used = True
        original_runner = self.runner
        with binding.open() if binding is not None else nullcontext():
            self.runner = recorder
            try:
                draft = super().run(check, env, values, adapter, workdir)
            finally:
                self.runner = original_runner
            if binding is not None:draft=binding.collect(draft,recorder=recorder,workdir=workdir)
        path = Path(workdir) / ARTIFACT
        path.write_bytes(canonical_json(recorder.seal()))
        from guard.executors.base import DraftArtifact
        draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector=self.name + '/' + self.version))
        if binding is not None:
            hashes=list(getattr(binding,'preparation_hashes',[]))
            monitor={'schema':'guard-sglang-response-gateway-preparation-monitor/1',
                'preparation_calls':len(hashes),'preparation_changed':bool(getattr(binding,'preparation_changed',False)),
                'first_preparation_sha256':hashes[0] if hashes else None,
                'last_preparation_sha256':hashes[-1] if hashes else None,
                'preparation_sha256s':hashes,'all_preparations_identical':len(set(hashes))<=1,
                'receipt_snapshot_calls':int(getattr(recorder,'preparation_calls',0))}
            monitor_path=Path(workdir)/MONITOR
            monitor_path.write_bytes(canonical_json(monitor))
            draft.artifacts.append(DraftArtifact(name=MONITOR, path=monitor_path,
                collector=self.name + '/' + self.version))
        return draft


def observed_response_factory(config):
    # Preserve the existing explicit profile and root target/env checks.
    from .response_execution import response_content_factory
    original = response_content_factory(config)
    return ObservedResponseContentExecutor(original.config, environ=original.environ)


def recipe_files():
    from .response_report import recipe_files as parent
    return parent() | {Path(__file__)}
