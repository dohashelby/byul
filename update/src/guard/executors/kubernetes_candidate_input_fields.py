"""Bound field controls and candidate structure; token/code verdicts stay unknown."""
from pathlib import Path
import math
import uuid

from guard.adapters.engine_provider import get_provider
from guard.collectors.installed_sources import capture as capture_sources
from guard.collectors.owned_profiler import collect, verify_sources
from guard.models import canonical_json, sha256_hex, utcnow, DataOrigin, ExecStatus
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from guard.runtime.kubernetes_request_control import KubernetesRequestControlHTTP
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_normal_token_input import _normal_exchange
from .lifecycle_common_input_consumption import _read

OPTION = 'input_path_candidate_only'
NORMAL_OPTION = 'normal_input_path_only'


class KubernetesCandidateInputFieldsExecutor:
    name = 'input_validation'
    version = '0.1.0+k8s-candidate-input-fields'

    def __init__(self, cfg, *, policy_scope, runner=None, expected_target_sha256=None):
        self.cfg, self.policy_scope, self.runner, self.expected_target = cfg, policy_scope, runner, expected_target_sha256

    def validate_policy(self, check, values):
        if (check.executor != self.name or self.cfg.get(OPTION) is not True
                or type(self.cfg.get(NORMAL_OPTION, False)) is not bool
                or set(self.cfg) - {OPTION, NORMAL_OPTION, 'target', 'prepared', 'kubectl_binary', 'request_timeout', 'max_duration_seconds'}
                or any(type(self.cfg.get(k)) is not str or not self.cfg[k] for k in ('target', 'prepared'))
                or not callable(self.policy_scope)):
            raise ValueError('CANDIDATE_INPUT_FIELDS_MODE_UNSUPPORTED')
        self.policy_scope(check, values)
        for key, default, maximum in (('request_timeout', 10, 30), ('max_duration_seconds', 300, 300)):
            v = self.cfg.get(key, default)
            if type(v) not in (int, float) or not math.isfinite(v) or not 0 < v <= maximum:
                raise ValueError('CANDIDATE_INPUT_FIELDS_DURATION_INVALID')

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        target, target_file = _read(self.cfg['target'])
        prepared, prepared_file = _read(self.cfg['prepared'])
        target_sha, prepared_sha = (sha256_hex(canonical_json(v)) for v in (target, prepared))
        if self.expected_target is not None and self.expected_target != target_sha:
            raise ValueError('CANDIDATE_INPUT_FIELDS_TARGET_BINDING_INVALID')
        provider = get_provider(env.engine.name)
        normal_only = self.cfg.get(NORMAL_OPTION, False)
        args = (env, prepared, self.cfg['prepared'], check, values)
        strategy = provider.evidence_contract('candidate_input_field_control', *(args + (True,) if normal_only else args))
        metadata = KubernetesHTTP(target, env, runner=self.runner, duration=self.cfg.get('max_duration_seconds', 300),
            binary=self.cfg.get('kubectl_binary', 'kubectl'), profile=REQUEST_BINDING_PROFILE)
        started, diagnostics, cleanup, trials, http_reports = utcnow(), [], [], [], []
        before = private = native = tokenizer = token_ids = None
        fixture_count = None
        try:
            before = verify_sources(metadata, strategy['collection'], target=target, target_sha256=target_sha)
            p = capture_sources(metadata, strategy['preflight_profile'], target_sha256=target_sha)
            if p['binding_sha256'] != before['binding_sha256']: raise ValueError
            private = strategy['validate_preflight'](p['inventory'])
        except Exception: diagnostics.append('CANDIDATE_INPUT_SOURCE_OR_PRIVATE_PREFLIGHT_UNAVAILABLE')
        ready = private is not None
        if ready and check.id == 'REQ-08' and not normal_only:
            try:
                body = {'model': metadata.api_model, 'prompt': 'ping', 'add_special_tokens': False, 'return_token_strs': False}
                _, document, tokenizer, errors = _normal_exchange(metadata, '/tokenize', 'tokenize-A', body,
                    min(self.cfg.get('request_timeout', 10), metadata.deadline - metadata.clock()))
                cleanup.extend(errors)
                token_ids = document.get('tokens') if document else None
                count = len(token_ids) if type(token_ids) is list else None
                window = target['comparison_config']['launch']['max_model_len']
                kind = provider.evidence_contract('normal_tokenizer_window_kind', env)
                reported = document.get('max_model_len') if document else None
                if (type(window) is not int or window <= 1 or type(reported) is not int
                        or not (reported >= window if kind == 'tokenizer_max_length' else reported == window)
                        or count is None or not 1 <= count <= 64 or count + 1 > window
                        or type(document.get('count')) is not int or document['count'] != count
                        or any(type(v) is not int or not 0 <= v < 2**31 for v in token_ids)):
                    raise ValueError
                fixture_count = count
            except Exception:
                token_ids, ready = None, False
                diagnostics.append('CANDIDATE_INPUT_OWNED_TOKEN_FIXTURE_UNAVAILABLE')
        for index, field in enumerate(strategy['fields']):
            token, transport, control = uuid.uuid4().hex, None, None
            if ready:
                try:
                    control = strategy['field_control'](index, token_ids)
                    transport = KubernetesRequestControlHTTP(target, env, strategy=control['http'], runner=self.runner,
                        binary=self.cfg.get('kubectl_binary', 'kubectl'), duration=min(300, metadata.deadline - metadata.clock()))
                    transport.deadline = metadata.deadline
                    transport.clock = metadata.clock
                except Exception: diagnostics.append('CANDIDATE_INPUT_FIELD_CONTROL_UNAVAILABLE:' + str(index))
            before_ok = False
            for phase in (('before', 'after') if normal_only else ('before', 'challenge', 'after')):
                row = {'field': field, 'field_index': index, 'phase': phase, 'attempted': False, 'outcome': None,
                    'normal_shape_verified': False, 'bounded_response_verified': False, 'rid_hmac_sha256': None}
                trials.append(row)
                if transport is None or phase == 'challenge' and not before_ok: continue
                try:
                    row.update(strategy['trial_fingerprints'](index, phase, token))
                    row.update(attempted=True, started_at=utcnow().isoformat())
                    row.update(transport.perform(phase, token, min(self.cfg.get('request_timeout', 10), metadata.deadline - metadata.clock())))
                    row.update(control['response_metadata'](phase))
                    if phase == 'before': before_ok = row['normal_shape_verified']
                except Exception: diagnostics.append('CANDIDATE_INPUT_TRIAL_UNAVAILABLE:' + str(index) + ':' + phase)
                finally:
                    if row['attempted']: row['finished_at'] = utcnow().isoformat()
            if transport is not None:
                report = transport.report()
                report['requests'] = [{k: v for k, v in row.items() if k != 'request_id_sha256'} for row in report['requests']]
                http_reports.append(report);cleanup.extend(report['cleanup_errors'])
        if private is not None:
            try:
                native = collect(metadata, strategy['collection'], target=target, target_sha256=target_sha,
                                 kind='input-path', diagnostics=diagnostics)
                if native['binding_sha256'] != before['binding_sha256']: raise ValueError
                for key, digest in (('target', target_file), ('prepared', prepared_file)):
                    _read(self.cfg[key], expected_file={'path': str(Path(self.cfg[key]).absolute()), 'sha256': digest})
            except Exception:
                native = None;diagnostics.append('CANDIDATE_INPUT_SEALED_COLLECTION_OR_LOCAL_INPUT_UNAVAILABLE')
        analysis = provider.evidence_contract('candidate_input_field_analysis', native, trials, check, values)
        normals = [r for r in trials if r['phase'] != 'challenge']
        normal = all(r['attempted'] and r['normal_shape_verified'] and r['bounded_response_verified'] for r in normals)
        for r in analysis['trials']:
            if r['phase'] != 'challenge' and (not r['scope_matched_conversion_returns'] or not r['validation_create_object_correspondence']):
                diagnostics.append('CANDIDATE_INPUT_NORMAL_NATIVE_CORRESPONDENCE_UNVERIFIED')
        challenges = all(r['attempted'] and r['bounded_response_verified'] and (str(r['outcome']) in values['rejection_codes']
            or r['normal_shape_verified']) for r in trials if r['phase'] == 'challenge')
        report = metadata.report();cleanup.extend(report['cleanup_errors'])
        summary = {'profile': 'candidate-input-fields/1', 'check_id': check.id, 'analysis': analysis, 'source_before': before,
            'normal_observation_only': normal_only, 'challenge_scope_planned': not normal_only,
            'challenge_request_attempted': any(r['phase'] == 'challenge' and r['attempted'] for r in trials),
            'field_labels_are_normal_control_slots': normal_only,
            'private_before': private, 'native': native, 'metadata_transport': report, 'http_transports': http_reports,
            'tokenizer_control': tokenizer, 'owned_token_fixture_count': fixture_count,
            'environment_sha256': env.ref().sha256, 'target_sha256': target_sha, 'prepared_sha256': prepared_sha,
            'policy_sha256': sha256_hex(canonical_json(values)), 'diagnostics': sorted(set(diagnostics)),
            'native_producer_registered': False, 'whole_check_complete': False, 'runtime_qualified': False, 'gpu_execution': False}
        artifacts = []
        try:
            path = Path(workdir) / 'input-fields-candidate.json';path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream: stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        except OSError: cleanup.append('CANDIDATE_INPUT_FIELDS_ARTIFACT_UNAVAILABLE')
        bound = bool(native and native['projection']['all_current_process_contexts_verified'])
        return EvidenceDraft(status=ExecStatus.COMPLETED if bound and normal and challenges and not diagnostics and not cleanup
            and not report['collection_gap'] and not any(r['collection_gap'] for r in http_reports) else ExecStatus.ABORTED,
            data_origin=DataOrigin.EXAMPLE if metadata.process_observation_origin == 'EXAMPLE' else DataOrigin.DECLARED,
            observations=analysis['observations'], normal_control={'attempted': any(r['attempted'] for r in normals),
                'succeeded': normal if any(r['attempted'] for r in normals) else None,
                'detail': 'Fixed field controls and candidate conversion/validation/object correspondence; token/code consumption unverified.'},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps], artifacts=artifacts,
            cleanup_errors=cleanup, config={OPTION: True, NORMAL_OPTION: normal_only,
                'target_sha256': target_sha, 'prepared_sha256': prepared_sha},
            started_at=started, finished_at=utcnow())
