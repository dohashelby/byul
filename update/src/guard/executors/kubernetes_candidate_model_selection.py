"""One alias credential challenge with candidate metadata, without model retirement."""
from pathlib import Path
from datetime import timedelta
import math
import os
import re
import uuid

from guard.adapters.engine_provider import get_provider
from guard.collectors.installed_sources import capture as capture_sources
from guard.collectors.owned_profiler import collect, verify_sources
from guard.models import canonical_json, sha256_hex, utcnow, DataOrigin, ExecStatus
from guard.runtime.engine_http import KubernetesHTTP
from guard.runtime.kubernetes_http import MODEL_AUTHORIZATION_PROFILE
from guard.runtime.response_evidence import complete_body
from guard.runtime.bounded import strict_json
from .base import DraftArtifact, EvidenceDraft
from .content_common import control_state
from .kubernetes_model_authorization import normalize_policy, PROFILE
from .lifecycle_common_input_consumption import _read

OPTION = 'model_selection_candidate_only'
NORMAL_OPTION = 'normal_model_selection_only'


class KubernetesCandidateModelSelectionExecutor:
    name = 'model_authorization'
    version = '0.1.0+k8s-candidate-model-selection'

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg, self.runner, self.environ, self.expected_target = cfg, runner, os.environ if environ is None else environ, expected_target_sha256

    def validate_policy(self, check, values):
        normal_only = self.cfg.get(NORMAL_OPTION, False)
        roles = self.cfg.get('roles')
        if (check.id != 'REQ-05' or check.executor != self.name or check.collection_profile != PROFILE
                or type(normal_only) is not bool
                or self.cfg.get(OPTION) is not True or set(self.cfg) - {OPTION, NORMAL_OPTION, 'target', 'prepared', 'roles',
                    'kubectl_binary', 'max_duration_seconds'}
                or any(type(self.cfg.get(k)) is not str or not self.cfg[k] for k in ('target', 'prepared'))
                or type(roles) is not dict or set(roles) not in (
                    ({'allowed'}, {'allowed', 'denied'}) if normal_only else ({'allowed', 'denied'},))
                or any(type(v) is not str or re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}', v) is None for v in roles.values())
                or len(set(roles.values())) != len(roles)):
            raise ValueError('CANDIDATE_MODEL_MODE_UNSUPPORTED')
        duration = self.cfg.get('max_duration_seconds', 120)
        if type(duration) not in (int, float) or not math.isfinite(duration) or not 0 < duration <= 300:
            raise ValueError('CANDIDATE_MODEL_DURATION_INVALID')
        normalize_policy(values)

    def validate_declared_policy(self, check, values):
        from .run_binding import owned_keys
        now = utcnow()
        binding = {k: '0' * 64 for k in owned_keys(check) if k.endswith('_sha256')}
        binding.update(model_validity_start=now.isoformat(), model_validity_end=(now + timedelta(seconds=1)).isoformat())
        if set(binding) != owned_keys(check) or set(values) & set(binding): raise ValueError('CANDIDATE_MODEL_DECLARED_POLICY_INVALID')
        self.validate_policy(check, {**values, **binding})

    def _validate_model_grants(self, env, values):
        if any(type(value) is not str or not value for value in (env.model.id, env.model.revision)):
            raise ValueError('CANDIDATE_MODEL_IDENTITY_UNAVAILABLE')
        model = ':'.join(sha256_hex(value.encode()) for value in (env.model.id, env.model.revision))
        grants = values['selected_model_grants']
        allowed = values['allowed_principal_sha256']
        denied = values['denied_principal_sha256']
        if f'{allowed}:{model}' not in grants or f'{denied}:{model}' in grants:
            raise ValueError('CANDIDATE_MODEL_BINDING_INVALID')

    def prepared_declaration(self, check, env, values):
        self.validate_declared_policy(check, values)
        self._validate_model_grants(env, values)
        prepared, _ = _read(self.cfg['prepared'])
        strategy = get_provider(env.engine.name).evidence_contract(
            'candidate_model_selection_control', env, prepared, self.cfg['prepared'])
        if strategy is None:
            raise ValueError('CANDIDATE_MODEL_PREPARED_UNVERIFIED')

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        self._validate_model_grants(env, values)
        start, end, _, _ = normalize_policy(values)
        target, target_file = _read(self.cfg['target'])
        prepared, prepared_file = _read(self.cfg['prepared'])
        target_sha, prepared_sha = (sha256_hex(canonical_json(v)) for v in (target, prepared))
        if (target_sha != values['model_target_sha256'] or values['model_environment_sha256'] != env.ref().sha256
                or self.expected_target is not None and self.expected_target != target_sha or not start <= utcnow() <= end):
            raise ValueError('CANDIDATE_MODEL_BINDING_INVALID')
        normal_only = self.cfg.get(NORMAL_OPTION, False)
        roles = ('allowed',) if normal_only else ('allowed', 'denied')
        keys = {role: self.environ.get(self.cfg['roles'][role]) for role in roles}
        if (any(type(v) is not str or re.fullmatch('[A-Za-z0-9._~+/-]{1,4096}={0,2}', v) is None for v in keys.values())
                or len(set(keys.values())) != len(roles)): raise ValueError('CANDIDATE_MODEL_CREDENTIALS_INVALID')
        provider = get_provider(env.engine.name)
        strategy = provider.evidence_contract('candidate_model_selection_control', env, prepared, self.cfg['prepared'])
        transport = KubernetesHTTP(target, env, duration=min(self.cfg.get('max_duration_seconds', 120), (end-utcnow()).total_seconds()),
            runner=self.runner, binary=self.cfg.get('kubectl_binary', 'kubectl'), profile=MODEL_AUTHORIZATION_PROFILE)
        started, diagnostics, cleanup = utcnow(), [], []
        before = private = native = None
        trials, token = [], uuid.uuid4().hex
        try:
            before = verify_sources(transport, strategy['collection'], target=target, target_sha256=target_sha)
            packet = capture_sources(transport, strategy['preflight_profile'], target_sha256=target_sha)
            if packet['binding_sha256'] != before['binding_sha256']: raise ValueError
            private = strategy['validate_preflight'](packet['inventory'])
        except Exception: diagnostics.append('CANDIDATE_MODEL_SOURCE_OR_PRIVATE_PREFLIGHT_UNAVAILABLE')
        phases = (('before', 'allowed'), ('after', 'allowed')) if normal_only else (
            ('before', 'allowed'), ('challenge', 'denied'), ('after', 'allowed'))
        for phase, role in phases:
            row = {'phase': phase, 'credential_role': role, 'attempted': False, 'outcome': None,
                'normal_shape_verified': False, 'capture_complete': False, 'rid_hmac_sha256': None}
            trials.append(row)
            if private is None or phase == 'challenge' and not trials[0]['normal_shape_verified']: continue
            try:
                if not start <= utcnow() <= end: raise ValueError
                rid = 'byul-req05-model-' + token + '-' + phase
                row['rid_hmac_sha256'] = strategy['fingerprint'](rid)
                body = {'model': transport.api_model, 'messages': [{'role': 'user', 'content': 'hello'}], 'max_tokens': 1, 'stream': False}
                request = {'id': 'req05-model-' + phase, 'method': 'POST', 'mode': 'json',
                    'url': target['engine']['trusted_url'].rstrip('/') + '/v1/chat/completions',
                    'headers': {'X-Request-Id': rid, 'Authorization': 'Bearer ' + keys[role]}, 'body': body}
                row.update(attempted=True, started_at=utcnow().isoformat())
                response, = transport('kubernetes-probe', [request], 10)
                row.update(outcome=response.get('outcome'), capture_complete=response.get('capture_complete') is True)
                raw = complete_body(response)
                row['normal_shape_verified'] = bool(raw and type(strict_json(raw, limit=131072)) is dict
                    and control_state(response, transport.api_model, '/v1/chat/completions') == 'pass')
                row['finished_at'] = utcnow().isoformat()
                if not start <= utcnow() <= end: raise ValueError
            except Exception: diagnostics.append('CANDIDATE_MODEL_TRIAL_UNAVAILABLE:' + phase)
        if private is not None:
            try:
                native = collect(transport, strategy['collection'], target=target, target_sha256=target_sha, kind='model-selection')
                if native['binding_sha256'] != before['binding_sha256']: raise ValueError
                for key, digest in (('target', target_file), ('prepared', prepared_file)):
                    _read(self.cfg[key], expected_file={'path': str(Path(self.cfg[key]).absolute()), 'sha256': digest})
            except Exception:
                native = None;diagnostics.append('CANDIDATE_MODEL_SEALED_COLLECTION_OR_LOCAL_INPUT_UNAVAILABLE')
        analysis = provider.evidence_contract('candidate_model_selection_analysis', native, trials)
        normal = trials[0]['normal_shape_verified'] and trials[-1]['normal_shape_verified']
        challenge = normal_only or (trials[1]['attempted'] and trials[1]['capture_complete']
            and (trials[1]['outcome'] in (401, 403) or trials[1]['normal_shape_verified']))
        report = transport.report();cleanup.extend(report['cleanup_errors'])
        summary = {'profile': 'candidate-model-selection/1', 'analysis': analysis, 'source_before': before,
            'normal_observation_only': normal_only, 'challenge_scope_planned': not normal_only,
            'challenge_request_attempted': any(r['phase'] == 'challenge' and r['attempted'] for r in trials),
            'declared_model_policy_binding': {
                'model_id_sha256': sha256_hex(env.model.id.encode()),
                'model_revision_sha256': sha256_hex(env.model.revision.encode()),
                'selected_model_grants_sha256': sha256_hex(canonical_json(values['selected_model_grants'])),
                'declared_allowed_principal_sha256': values['allowed_principal_sha256'],
                'declared_denied_principal_sha256': values['denied_principal_sha256'],
                'credential_role_is_verified_gateway_principal': False,
                'gateway_principal_mapping_verified': False,
                'worker_model_revision_verified': False, 'operational_policy_approval_observed': False},
            'private_before': private, 'native': native, 'transport': report, 'diagnostics': sorted(set(diagnostics)),
            'environment_sha256': env.ref().sha256, 'target_sha256': target_sha, 'prepared_sha256': prepared_sha,
            'policy_sha256': sha256_hex(canonical_json(values)), 'native_producer_registered': False,
            'principal_identity_verified': False, 'final_model_identity_verified': False, 'whole_check_complete': False,
            'runtime_qualified': False, 'gpu_execution': False, 'retirement_or_model_mapping_changed': False}
        artifacts = []
        try:
            path = Path(workdir) / 'model-selection-candidate.json';path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream: stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        except OSError: cleanup.append('CANDIDATE_MODEL_ARTIFACT_UNAVAILABLE')
        bound = bool(native and native['projection']['all_current_process_contexts_verified'])
        return EvidenceDraft(status=ExecStatus.COMPLETED if bound and normal and challenge and not diagnostics and not cleanup
            and not report['collection_gap'] else ExecStatus.ABORTED,
            data_origin=DataOrigin.EXAMPLE if transport.process_observation_origin == 'EXAMPLE' else DataOrigin.DECLARED,
            observations=analysis['observations'], normal_control={'attempted': trials[0]['attempted'],
                'succeeded': normal if trials[0]['attempted'] else None, 'detail': 'Credential-labelled normal alias controls; final model lineage unverified.'},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps], artifacts=artifacts,
            cleanup_errors=cleanup, config={OPTION: True, NORMAL_OPTION: normal_only,
                'target_sha256': target_sha, 'prepared_sha256': prepared_sha},
            started_at=started, finished_at=utcnow())
