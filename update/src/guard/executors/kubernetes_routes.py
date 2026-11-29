"""REQ01/03 reuse existing safe probes, collectors and judges on owned Pods."""
from dataclasses import replace
from pathlib import Path
import math
import re

from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, ExecStatus, ORIGIN_STRENGTH, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP, PROFILE
from .base import DraftArtifact
from .direct_route import DirectRouteExecutor
from .role_route import RoleRouteExecutor
from .http_common import Ctx, RequestBatch, add_functional, functional_results, incomplete_artifact_capture, send_and_record


NORMAL_ROLE_ROUTES_OPTION = 'normal_role_routes_only'
_GENERAL_CONTROL = ('POST', '/v1/completions', 'general')
_ADMIN_READ = ('GET', '/metrics', 'admin')


def _with_consistent_completion_body(response):
    body, size = response.get('body'), response.get('body_bytes')
    if type(body) is not str or type(size) is not int:
        return response
    try:
        if len(body.encode('utf-8')) == size:
            return response
    except UnicodeError:
        pass
    return {**response, 'body': None}


class _KubernetesRoutes:
    configuration_keys = {'target', 'roles', 'allowed_key_env', 'denied_key_env', 'wrong_key_env', 'admin_role',
                          'principals_policy', 'comparison_routes', 'request_timeout', 'kubectl_binary', 'max_duration_seconds'}

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        super().__init__(cfg, environ=environ)
        self._kubectl_runner = runner
        self._target_pin = expected_target_sha256
        if expected_target_sha256 is not None and (type(expected_target_sha256) is not str or re.fullmatch('[0-9a-f]{64}', expected_target_sha256) is None):
            raise ValueError('KUBERNETES_ROUTE_CONFIGURATION_INVALID')

    def preview_reuse_inputs(self, check, env, values, adapter):
        return None

    def validate_policy(self, check, values):
        if check.id != self.check_id or check.route_scope is None:
            raise ValueError('KUBERNETES_ROUTE_PROFILE_UNSUPPORTED')
        super().validate_policy(check, values)

    def _read_target(self):
        target = load_bounded_json(self.cfg['target'])
        if self._target_pin is not None and sha256_hex(canonical_json(target)) != self._target_pin:
            raise ValueError
        return target

    def _route_keys(self, target):
        return self.keys()

    def _request_timeout(self):
        timeout = self.cfg.get('request_timeout', 3)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 120:
            raise ValueError
        return float(timeout)

    def _transport(self, target, env, *, runner=None):
        return KubernetesRoutesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 300),
            binary=self.cfg.get('kubectl_binary', 'kubectl'), runner=self._kubectl_runner if runner is None else runner)

    def _route_inputs(self, *, expected_target_sha256=None):
        if type(self.cfg) is not dict or set(self.cfg) - self.configuration_keys:
            raise ValueError
        if any(re.fullmatch('[A-Za-z0-9_.-]{1,64}', role) is None for role in self.roles()):
            raise ValueError
        target = self._read_target()
        if (self.check_id == 'REQ-01' and not target['direct_targets']
                or expected_target_sha256 is not None and sha256_hex(canonical_json(target)) != expected_target_sha256):
            raise ValueError
        return target, self._request_timeout()

    def run(self, check, env, policy_values, adapter, workdir):
        self.validate_policy(check, policy_values)
        try:
            if adapter is None:
                raise ValueError
            target, timeout = self._route_inputs()
            keys = self._route_keys(target)
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError('KUBERNETES_ROUTE_CONFIGURATION_INVALID') from None
        transport = self._transport(target, env)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values,
                  timeout=timeout, allow_mutating=False,
                  keys=keys, secrets=[x for x in keys.values() if x], cprobe=transport,
                  workdir=workdir, started=utcnow(), http_probe_profile=PROFILE)
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()['cleanup_errors'])
        if transport.injected:
            draft.data_origin = DataOrigin.EXAMPLE
        path = Path(workdir)/'kubernetes_route_binding.json'
        try:
            path.write_bytes(canonical_json(transport.report()))
            draft.artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        except Exception:
            draft = incomplete_artifact_capture(draft)
        return draft


class KubernetesDirectRouteExecutor(_KubernetesRoutes, DirectRouteExecutor):
    check_id = 'REQ-01'

    def prepared_direct_routes(self, check, env, values, *, expected_target_sha256=None):
        """Validate local route bindings without looking up credentials or contacting any Pod."""
        try:
            self.validate_policy(check, values)
        except RuntimeError:
            raise ValueError('KUBERNETES_ROUTE_POLICY_INVALID') from None
        try:
            target, _ = self._route_inputs(expected_target_sha256=expected_target_sha256)
        except (KeyError, TypeError, ValueError, OSError, OverflowError):
            raise ValueError('KUBERNETES_ROUTE_CONFIGURATION_INVALID') from None

        def offline_runner(*args, **kwargs):
            raise RuntimeError('KUBERNETES_ROUTE_READINESS_IO_UNAVAILABLE')

        try:
            self._transport(target, env, runner=offline_runner)
        except KubernetesBindingError as error:
            raise ValueError(str(error)) from None
        except OverflowError:
            raise ValueError('KUBERNETES_ROUTE_CONFIGURATION_INVALID') from None


class KubernetesRoleRouteExecutor(_KubernetesRoutes, RoleRouteExecutor):
    check_id = 'REQ-03'
    configuration_keys = _KubernetesRoutes.configuration_keys | {NORMAL_ROLE_ROUTES_OPTION}
    normal_configuration_keys = {NORMAL_ROLE_ROUTES_OPTION, 'target', 'roles', 'admin_role', 'request_timeout',
                                 'kubectl_binary', 'max_duration_seconds'}

    def validate_policy(self, check, values):
        super().validate_policy(check, values)
        if type(self.cfg) is not dict or NORMAL_ROLE_ROUTES_OPTION not in self.cfg:
            return
        roles = self.cfg.get('roles')
        kinds = values.get('general_allowed_kinds') if type(values) is dict else None
        probes = {(p.method, p.path, p.as_role): p for p in check.functional_probes}
        if (self.cfg[NORMAL_ROLE_ROUTES_OPTION] is not True or set(self.cfg) - self.normal_configuration_keys
                or type(roles) is not dict or 'general' not in roles or set(roles) - {'general', 'admin'}
                or self.cfg.get('admin_role', 'admin') != 'admin'
                or any(type(name) is not str or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) for name in roles.values())
                or type(kinds) is not list or 'inference' not in kinds
                or any(type(kind) is not str or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', kind) for kind in kinds)
                or len(check.functional_probes) != 2 or set(probes) != {_GENERAL_CONTROL, _ADMIN_READ}
                or any(p.via != 'gateway' or p.expect != [200] for p in probes.values())
                or probes[_GENERAL_CONTROL].body != {'model': '{model}', 'prompt': 'ping', 'max_tokens': 1}
                or type(probes[_GENERAL_CONTROL].body['max_tokens']) is not int
                or probes[_ADMIN_READ].body is not None):
            raise ValueError('KUBERNETES_NORMAL_ROLE_ROUTE_SCOPE_INVALID')

    def _read_normal_target(self, *, expected_target_sha256=None):
        from guard.adapters.vllm_file_read_sensor import dependency

        pins = [pin for pin in (self._target_pin, expected_target_sha256) if pin is not None]
        target = strict_json(dependency(self.cfg['target'], None), limit=65536)
        if (type(target) is not dict or target.get('lab') is not False or not pins
                or any(type(pin) is not str or not re.fullmatch(r'[a-f0-9]{64}', pin) for pin in pins)
                or type(target.get('gateway_known_routes', [])) is not list):
            raise ValueError
        digest = sha256_hex(canonical_json(target))
        if any(pin != digest for pin in pins):
            raise ValueError
        return target

    def _read_target(self):
        if self.cfg.get(NORMAL_ROLE_ROUTES_OPTION) is True:
            return self._read_normal_target()
        return super()._read_target()

    def _normal_general_key(self, roles):
        general = self._environ.get(roles['general'])
        if not general:
            raise ValueError('KUBERNETES_NORMAL_ROLE_ROUTE_GENERAL_CREDENTIAL_UNAVAILABLE')
        return general

    def _route_keys(self, target):
        if self.cfg.get(NORMAL_ROLE_ROUTES_OPTION) is not True:
            return super()._route_keys(target)
        roles = self.roles()
        general = self._normal_general_key(roles)
        keys = {'general': general}
        if 'admin' in roles and {'method': 'GET', 'path': '/metrics'} in target.get('gateway_known_routes', []):
            admin = self._environ.get(roles['admin'])
            if admin and admin != general:
                keys['admin'] = admin
        return keys

    def prepared_normal_role_routes(self, check, env, values, *, expected_target_sha256=None,
                                    require_general_credential=False):
        """Qualify the Gateway declaration, optionally checking live general credential availability."""
        self.validate_policy(check, values)
        try:
            if self.cfg.get(NORMAL_ROLE_ROUTES_OPTION) is not True:
                raise ValueError
            self._request_timeout()
            target = self._read_normal_target(expected_target_sha256=expected_target_sha256)
        except (KeyError, TypeError, ValueError, OSError, OverflowError):
            raise ValueError('KUBERNETES_ROUTE_CONFIGURATION_INVALID') from None
        if require_general_credential:
            self._normal_general_key(self.roles())
        try:
            self._transport(target, env)
        except KubernetesBindingError as error:
            raise ValueError(str(error)) from None
        except OverflowError:
            raise ValueError('KUBERNETES_ROUTE_CONFIGURATION_INVALID') from None

    def collect(self, ctx):
        if self.cfg.get(NORMAL_ROLE_ROUTES_OPTION) is not True:
            return super().collect(ctx)
        planned = ctx.check.functional_probes
        selected = [probe for probe in planned if probe.as_role in ctx.keys]
        normal_ctx = replace(ctx, check=ctx.check.model_copy(update={'functional_probes': selected}))
        batch = RequestBatch(network=ctx.external_net)
        probes = add_functional(normal_ctx, batch)
        results = send_and_record(normal_ctx, batch, {})
        # The frozen HTTP producer reports a status only with response phase and byte count.
        observed = {
            path: result for (_, _, path, _, _), result, outcome in results
            if outcome != 'probe_unavailable' and (type(outcome) is not int or (
                result.get('phase') == 'response' and type(result.get('body_bytes')) is int
                and result['body_bytes'] >= 0))
        }
        general = ' '.join(_GENERAL_CONTROL[:2])
        if general in observed and observed[general].get('outcome') == 200:
            observed[general] = _with_consistent_completion_body(observed[general])
        verified_probes = {key: probes[key] for key in observed}
        functional, statuses, normal = functional_results(verified_probes, observed, ctx.api_model)
        missing = [probe.id for probe in planned if probe.id not in observed]
        if missing:
            normal['succeeded'] = False if any(value == 'fail' for value in functional.values()) else None
        observations = {spec.key: {'value': None, 'collected': False} for spec in ctx.check.required_observations}
        observations.update(functional_probes_planned={'value': [probe.id for probe in planned], 'collected': True},
                            functional_probe_results={'value': functional, 'collected': bool(functional)})
        summary = {'functional_probe_results': functional, 'functional_probe_status': statuses,
                   'functional_probes_missing': missing,
                   'fixture': {'scope': 'owned-gateway-role-controls', 'probes': [probe.id for probe in selected]}}
        return observations, normal, [], summary

    def _finish(self, ctx):
        draft = super()._finish(ctx)
        if self.cfg.get(NORMAL_ROLE_ROUTES_OPTION) is True and ctx.cprobe.report()['collection_gap']:
            draft.data_origin = min(draft.data_origin, DataOrigin.DECLARED, key=ORIGIN_STRENGTH.get)
            draft.status = ExecStatus.ABORTED
            draft.abort_reason = draft.abort_reason or 'KUBERNETES_NORMAL_ROLE_ROUTE_COLLECTION_INCOMPLETE'
        return draft
