"""Per-check fixed client procedure plus owned unqualified request metadata."""
from pathlib import Path
import uuid

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture as capture_sources
from guard.collectors.owned_profiler import collect, verify_sources
from guard.configuration import RETRY_NONOCCURRENCE_OPTION
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_request_control import KubernetesRequestControlHTTP
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_request_termination import normalize_policy as termination_policy, _time
from .kubernetes_request_attempts import normalize_policy as attempt_policy
from .kubernetes_retry_nonoccurrence import normalize_policy as retry_policy

OPTION = 'request_identity_control_only'
CHECKS = {'LIF-10': ('lif10', 'termination', 'kubernetes-request-termination-observation-v1', termination_policy),
          'LIF-12': ('lif12', 'retry', 'kubernetes-automatic-retry-record-observation-v1', retry_policy),
          'REQ-12': ('req12', 'attempt', 'kubernetes-request-attempt-observation-v1', attempt_policy)}
SCOPE_GAPS = {
    'LIF-10': {'actual_cancellation_and_work_termination_unverified', 'worker_gpu_resource_release_unverified',
               'termination_deadline_not_measured'},
    'LIF-12': {'automatic_retry_subject_and_trigger_unverified', 'previous_work_termination_unverified',
               'retry_overlap_and_cost_unverified', 'retry_outside_selected_asgi_context_unobserved'},
    'REQ-12': {'actual_cancellation_target_unverified', 'late_output_recipient_unverified',
               'automatic_retry_attempt_link_unverified'},
}


class KubernetesCandidateRequestControlExecutor:
    name = 'request_termination'
    version = '0.1.0+k8s-candidate-request-control'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None, prepared_validator=None):
        self.cfg, self.runner, self.expected_target_sha256 = cfg, runner, expected_target_sha256
        self._prepared_validator=prepared_validator

    def prepared_recording(self, *, expected_sha256=None):
        """Validate the declared candidate session without engine/transport I/O."""
        try:
            prepared=load_bounded_json(self.cfg['prepared'])
            if (not callable(self._prepared_validator) or expected_sha256 is not None
                    and sha256_hex(canonical_json(prepared))!=expected_sha256):raise ValueError
            self._prepared_validator(prepared)
            return prepared
        except (KeyError,OSError,TypeError,ValueError):
            raise ValueError('CANDIDATE_REQUEST_PREPARED_UNVERIFIED') from None

    def keys(self):
        return {}

    def validate_policy(self, check, values):
        if check.id not in CHECKS or check.executor != self.name or check.collection_profile != CHECKS[check.id][2]:
            raise ValueError('CANDIDATE_REQUEST_CONTROL_PROFILE_UNSUPPORTED')
        CHECKS[check.id][3](values)
        if ((check.id == 'LIF-12') != (self.cfg.get(RETRY_NONOCCURRENCE_OPTION) is True)
                or check.id != 'LIF-12' and RETRY_NONOCCURRENCE_OPTION in self.cfg
                or set(self.cfg) - {OPTION, 'target', 'prepared', 'kubectl_binary', 'max_duration_seconds', RETRY_NONOCCURRENCE_OPTION}
                or self.cfg.get(OPTION) is not True):
            raise ValueError('CANDIDATE_REQUEST_CONTROL_MODE_UNSUPPORTED')

    def run(self, check, env, values, adapter, workdir, *, expected_prepared_sha256=None):
        self.validate_policy(check, values)
        slot, prefix, _, normalize = CHECKS[check.id]
        start, end = normalize(values)
        target=load_bounded_json(self.cfg['target'])
        prepared=(self.prepared_recording(expected_sha256=expected_prepared_sha256) if expected_prepared_sha256 is not None
            else load_bounded_json(self.cfg['prepared']))
        target_sha, prepared_sha = (sha256_hex(canonical_json(value)) for value in (target, prepared))
        if (env.ref().sha256 != values[prefix + '_environment_sha256'] or target_sha != values[prefix + '_target_sha256']
                or self.expected_target_sha256 is not None and self.expected_target_sha256 != target_sha
                or not start <= utcnow() <= end):
            raise ValueError('CANDIDATE_REQUEST_CONTROL_BINDING_INVALID')
        strategy = get_provider(env.engine.name).evidence_contract('candidate_request_control', env, prepared, slot, self.cfg['prepared'])
        transport = KubernetesRequestControlHTTP(target, env, strategy=strategy['http'], runner=self.runner,
            duration=self.cfg.get('max_duration_seconds', 180), binary=self.cfg.get('kubectl_binary', 'kubectl'))
        started, token = utcnow(), uuid.uuid4().hex
        trials, missing, cleanup = [], [], []
        source_before = private_before = native = None
        ready = False
        try:
            source_before = verify_sources(transport, strategy['collection'], target=target, target_sha256=target_sha)
            packet = capture_sources(transport, strategy['preflight_profile'], target_sha256=target_sha)
            if packet['binding_sha256'] != source_before['binding_sha256']:
                raise ValueError
            private_before = strategy['validate_preflight'](packet['inventory'])
            ready = True
        except Exception:
            missing.append('CANDIDATE_REQUEST_SOURCE_OR_PRIVATE_PREFLIGHT_UNAVAILABLE')
        normal_before, closed = False, False
        for case in strategy['http']['cases']:
            trial = {'case_id': case, 'attempted': False, 'normal_shape_verified': False,
                'expected_client_close': False, 'external_request_hmac_sha256': None}
            trials.append(trial)
            if not ready or case != 'before' and not normal_before or case == 'replacement' and not closed:
                continue
            try:
                if not start <= utcnow() <= end:
                    raise ValueError
                trial['external_request_hmac_sha256'] = strategy['fingerprint'](case, token)
                trial.update(attempted=True, started_at=utcnow().isoformat())
                trial.update(transport.perform(case, token))
                if case == 'before':
                    normal_before = trial['normal_shape_verified']
                if case == 'disconnect':
                    closed = trial['expected_client_close']
                if not (closed if case == 'disconnect' else trial['normal_shape_verified']):
                    missing.append('CANDIDATE_REQUEST_CLIENT_CONTROL_UNVERIFIED:' + case)
            except Exception:
                missing.append('CANDIDATE_REQUEST_CONTROL_UNAVAILABLE:' + case)
            finally:
                if trial['attempted']:
                    trial['finished_at'] = utcnow().isoformat()
                    if not start <= _time(trial['started_at']) <= _time(trial['finished_at']) <= end:
                        missing.append('CANDIDATE_REQUEST_WINDOW_UNVERIFIED')
        if ready:
            try:
                native = collect(transport, strategy['collection'], target=target, target_sha256=target_sha, kind='request-identity')
                if native['binding_sha256'] != source_before['binding_sha256']:
                    raise ValueError
                if sha256_hex(canonical_json(load_bounded_json(self.cfg['prepared']))) != prepared_sha:
                    raise ValueError
            except Exception:
                native = None
                missing.append('CANDIDATE_REQUEST_SEALED_COLLECTION_UNAVAILABLE')
        transport_report = transport.report()
        cleanup.extend(transport_report['cleanup_errors'])
        assignments = [assignment for record in (native or {}).get('projection', {}).get('recordings', [])
            for assignment in record['summary']['assignments']]
        for trial in trials:
            matched = [row for row in assignments if row['asgi_request_hmac_sha256'] == trial['external_request_hmac_sha256']]
            trial['observed_assignment_count_for_external_id'] = len(matched)
            trial['observed_invocation_hmac_sha256'] = sorted({row['asgi_invocation_hmac_sha256'] for row in matched})
            if prepared['request_identity'][slot].get('native_flow_enabled') is True:
                flow_rows = []
                for recording in (native or {}).get('projection', {}).get('recordings', []):
                    observed = recording['summary']
                    if observed.get('physical_process_binding_verified') is not True:
                        continue
                    owners = {}
                    for assigned in observed['assignments']:
                        if assigned['asgi_request_hmac_sha256'] == trial['external_request_hmac_sha256']:
                            owners.setdefault((assigned['native_owner_hmac_sha256'], assigned['native_request_hmac_sha256']), set()).add(
                                assigned['asgi_invocation_hmac_sha256'])
                    for flow in observed.get('native_flow', []):
                        if not flow['source_pair_verified'] or not flow['selection_complete']:
                            continue
                        before = {row['native_request_hmac_sha256']: row for row in flow['requests_before']}
                        for row in flow['requests']:
                            invocations = owners.get((flow['native_owner_hmac_sha256'], row['native_request_hmac_sha256']), set())
                            if invocations and (flow['asgi_invocation_hmac_sha256'] is None or flow['asgi_invocation_hmac_sha256'] in invocations):
                                flow_rows.append({'point': flow['point'], 'phase': flow['phase'],
                                    'native_request_hmac_sha256': row['native_request_hmac_sha256'],
                                    'assignment_invocation_hmac_sha256': sorted(invocations),
                                    'operation': flow['operation'], 'parent_operation': flow['parent_operation'],
                                    'parent_encloses_call': flow['parent_encloses_call'],
                                    'context': observed['context'], 'started_ns': flow['started_ns'], 'finished_ns': flow['finished_ns'],
                                    'state_before': before[row['native_request_hmac_sha256']], 'state_after': row,
                                    'actual_worker_or_output_delivery_verified': False})
                trial['native_flow_candidates'] = flow_rows
                if trial['attempted'] and not flow_rows:
                    missing.append('CANDIDATE_REQUEST_FLOW_UNBOUND:' + trial['case_id'])
            if trial['attempted'] and not matched:
                missing.append('CANDIDATE_REQUEST_ASSIGNMENT_UNOBSERVED:' + trial['case_id'])
        native_gaps = set((native or {}).get('projection', {}).get('gaps', []))
        if prepared.get('native_scheduler_flow_integrated') is True:
            analysis = get_provider(env.engine.name).evidence_contract('candidate_scheduler_flow_analysis', prepared, native, trials, slot)
            for trial in trials:
                trial['scheduler_flow_candidates'] = analysis['trials'][trial['case_id']]
            missing.extend(analysis['gaps'])
        missing.extend(native_gaps - {'native_producer_unregistered', 'actual_retry_output_and_gpu_release_unverified',
                                    'per_check_policy_and_trial_binding_unverified'})
        gaps = sorted(set(missing) | SCOPE_GAPS[check.id] | {'native_producer_unregistered'})
        summary = {'profile': 'kubernetes-candidate-request-control/1', 'check_id': check.id, 'slot': slot,
            'trials': trials, 'source_before': source_before, 'private_before': private_before,
            'native': native, 'transport': transport_report, 'missing': gaps,
            'environment_sha256': env.ref().sha256, 'target_sha256': target_sha, 'prepared_sha256': prepared_sha,
            'automatic_retry_verified': False, 'late_output_delivery_verified': False,
            'worker_gpu_release_verified': False, 'native_producer_registered': False, 'whole_scope_complete': False}
        path = Path(workdir) / 'request-control.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        artifacts = []
        try:
            with path.open('xb') as stream:
                stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        except OSError:
            cleanup.append('CANDIDATE_REQUEST_ARTIFACT_UNAVAILABLE')
        normal_ok = all(row['attempted'] and row['normal_shape_verified'] for row in trials if row['case_id'] != 'disconnect')
        return EvidenceDraft(status=ExecStatus.ABORTED if missing or cleanup or transport_report['collection_gap'] or native is None else ExecStatus.COMPLETED,
            data_origin=DataOrigin.EXAMPLE if transport.process_observation_origin == 'EXAMPLE' else DataOrigin.DECLARED,
            observations={'activation_steps': {'value': trials, 'collected': True},
                'activation_violations': {'value': None, 'collected': False},
                'activation_missing': {'value': gaps, 'collected': True}, 'activation_scope_complete': {'value': False, 'collected': True}},
            normal_control={'attempted': trials[0]['attempted'], 'succeeded': normal_ok if trials[0]['attempted'] else None,
                'detail': 'Fixed normal/client-close controls and unqualified request assignment metadata only.'},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
            artifacts=artifacts,
            cleanup_errors=cleanup, config={OPTION: True, 'target_sha256': target_sha, 'prepared_sha256': prepared_sha},
            started_at=started, finished_at=utcnow())
