"""REQ-01 saved Gateway path plus direct-route/handler originals.

The existing saved Gateway normal and product-policy replay remains the
Gateway side.  This executor only adds the separately produced direct-route
and native-handler originals; it never sends a request or turns a declared
route, an HTTP status or a return value into a handler/registration proof.
"""
from pathlib import Path
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.collectors.model_mapping import request_model_name
from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.executors.observation_contract import fingerprint
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import _validate as validate_owned_target

from .catalog import RELEASES, SAVED_GATEWAY
from .gateway_originals import read_shared_normal
from .native_c.req01_originals import (join_req01_originals, project_req01_observations,
                                       saved_gateway_reference)
from .saved_gateway_bundle import PARTS, SCHEMA as BUNDLE_SCHEMA

PROFILE = 'sglang-req01-saved-gateway-direct-route-handler/1'
ARTIFACT = 'req01-direct-route-handler-join.json'


class Req01OriginalsExecutor:
    name = 'direct_route'
    version = '0.1.0+sglang-req01-originals'

    def __init__(self, config):
        self.config = config

    def _saved(self):
        return self.config['saved_gateway']

    def _gateway_reference(self, report, wire):
        return saved_gateway_reference(request_sha256=report['attempt']['request_sha256'],
            route=report['normal_route'], actor_sha256=report['reported_actor_sha256'],
            roles=report['recorded_roles'], wire=wire)

    def _bundle_wire(self, bundle_path):
        raw = Path(bundle_path).read_bytes()
        document = strict_json(raw, limit=65536)
        if (type(document) is not dict or document.get('schema') != BUNDLE_SCHEMA
                or set(document) != {'schema', 'environment_sha256', 'target_sha256',
                                     'expected_runtime', *PARTS}):
            raise ValueError('SGLANG_REQ01_SAVED_BUNDLE_INVALID')
        wire = document.get('wire')
        if (type(wire) is not dict or set(wire) != {'path', 'sha256'}
                or type(wire['path']) is not str or not wire['path']):
            raise ValueError('SGLANG_REQ01_SAVED_BUNDLE_INVALID')
        return dependency(wire['path'], wire['sha256'])

    def _parts(self):
        value = self._saved()
        if (type(value) is not dict
                or set(value) != {'target', 'target_sha256', 'bundle', 'bundle_sha256'}):
            raise ValueError('SGLANG_REQ01_ORIGINAL_EXECUTOR_CONFIG_INVALID')
        return value

    def prepare(self, check, env, values):
        saved = self._parts()
        direct = self.config.get('direct_route_originals') if type(self.config) is dict else None
        cycle = self.config.get('source_cycle') if type(self.config) is dict else None
        if (check.id != 'REQ-01' or check.executor != self.name or env.engine.name != 'sglang'
                or env.engine.version not in RELEASES.values()
                or SAVED_GATEWAY.get(check.id) != self.name
                or not fingerprint(saved['target_sha256'])
                or not fingerprint(saved['bundle_sha256'])
                or type(direct) is not dict or set(direct) != {'path', 'sha256'}
                or type(direct['path']) is not str or not direct['path']
                or not fingerprint(direct['sha256'])
                or type(cycle) is not str or not re.fullmatch(r'R[1-9][0-9]*', cycle)
                or type(values) is not dict or 'allowed_callers' not in values):
            raise ValueError('SGLANG_REQ01_ORIGINAL_EXECUTOR_SELECTION_INVALID')
        if (not any(param.key == 'allowed_callers' for param in check.policy_params)
                or type(values['allowed_callers']) is not list
                or any(type(caller) is not str or not caller for caller in values['allowed_callers'])):
            raise ValueError('SGLANG_REQ01_ORIGINAL_EXECUTOR_POLICY_INVALID')
        target = strict_json(dependency(saved['target'], None), limit=65536)
        target_sha = sha256_hex(canonical_json(target))
        if (type(target) is not dict
                or target.get('schema') != 'guard-kubernetes-request-binding-target/1'
                or target.get('lab') is not False or target_sha != saved['target_sha256']):
            raise ValueError('SGLANG_REQ01_TARGET_MISMATCH')
        validate_owned_target(target, env)
        api_model = request_model_name(env, target['model_mapping'])
        report = read_shared_normal(saved['bundle'], saved['bundle_sha256'], env=env,
                                    target=target, target_sha256=target_sha,
                                    api_model=api_model)
        wire = self._bundle_wire(saved['bundle'])
        direct_raw = dependency(direct['path'], direct['sha256'])
        document = strict_json(direct_raw, limit=2 * 1024 ** 2)
        if type(document) is not dict or not re.fullmatch('[0-9a-f]{64}', str(document.get('attempt_sha256'))):
            raise ValueError('SGLANG_REQ01_DIRECT_ROUTE_ORIGINALS_INVALID')
        joined = join_req01_originals(
            gateway=self._gateway_reference(report, wire), direct_route=document,
            version=env.engine.version, source_cycle=cycle,
            environment_sha256=env.ref().sha256, target_sha256=target_sha,
            attempt_sha256=document['attempt_sha256'])
        observations = project_req01_observations(joined, check=check)
        joined['shared_normal_reference'] = report['shared_normal_reference']
        joined['shared_normal_reference_sha256'] = report['shared_normal_reference_sha256']
        joined['direct_route_originals_sha256'] = direct['sha256']
        joined['gateway_data_origin'] = report['data_origin']
        return joined, observations

    def run(self, check, env, values, adapter, workdir):
        started = utcnow()
        joined, observations = self.prepare(check, env, values)
        path = Path(workdir) / ARTIFACT
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(canonical_json(joined))
        report = joined['gateway_reference']
        return EvidenceDraft(
            status=ExecStatus.COMPLETED,
            data_origin=DataOrigin(joined['gateway_data_origin']),
            normal_control={'attempted': False, 'succeeded': None},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
            observations=observations,
            artifacts=[DraftArtifact(name=path.name, path=path,
                                     collector=f"{self.name}/{self.version}")],
            config={'sglang_owned_profile': PROFILE,
                    'target_sha256': self._saved()['target_sha256'],
                    'gateway_saved_originals_sha256': self._saved()['bundle_sha256'],
                    'direct_route_originals_sha256': joined['direct_route_originals_sha256'],
                    'gateway_request_sha256': report['request_sha256'],
                    'actual_publisher_actor_clock_role_verified': False},
            started_at=started, finished_at=utcnow())


def req01_originals_factory(config):
    if type(config) is not dict or set(config) != {'profile', 'saved_gateway',
                                                   'direct_route_originals', 'source_cycle'}:
        raise ValueError('SGLANG_REQ01_ORIGINAL_EXECUTOR_CONFIG_INVALID')
    if config.get('profile') != PROFILE:
        raise ValueError('SGLANG_REQ01_ORIGINAL_EXECUTOR_SELECTION_INVALID')
    return Req01OriginalsExecutor({'saved_gateway': config['saved_gateway'],
                                   'direct_route_originals': config['direct_route_originals'],
                                   'source_cycle': config['source_cycle']})


__all__ = ['PROFILE', 'ARTIFACT', 'Req01OriginalsExecutor', 'req01_originals_factory']
