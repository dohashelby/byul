"""Per-check fixed client procedure plus owned unqualified request metadata."""
from pathlib import Path
from time import monotonic_ns, sleep
import uuid

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture as capture_sources
from guard.collectors.owned_profiler import collect, verify_sources
from guard.configuration import RETRY_NONOCCURRENCE_OPTION
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_request_control import KubernetesRequestControlHTTP
from guard.runtime.kubernetes_http import KubernetesBindingError
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_request_termination import normalize_policy as termination_policy, _time
from .kubernetes_request_attempts import normalize_policy as attempt_policy
from .kubernetes_retry_nonoccurrence import normalize_policy as retry_policy, validate_declared_policy as retry_declaration

OPTION = 'request_identity_control_only'
NORMAL_ATTEMPT_OPTION = 'normal_attempt_observation_only'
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


def candidate_request_observations(summary):
    """Exact rule inputs for an unregistered candidate, never collection flags.

    Campaign result.json stores whether a key was collected. The artifact
    stores its value. Keep this projection shared by run and read-only replay.
    """
    if (type(summary) is not dict or summary.get('profile') != 'kubernetes-candidate-request-control/1'
            or summary.get('check_id') not in CHECKS or type(summary.get('trials')) is not list
            or type(summary.get('missing')) is not list or summary.get('whole_scope_complete') is not False
            or summary.get('native_producer_registered') is not False):
        raise ValueError('CANDIDATE_REQUEST_OBSERVATION_INPUT_UNSUPPORTED')
    return {'activation_steps': {'value': summary['trials'], 'collected': True},
        'activation_violations': {'value': None, 'collected': False},
        'activation_missing': {'value': summary['missing'], 'collected': True},
        'activation_scope_complete': {'value': False, 'collected': True}}


def candidate_native_collection_gaps(native_gaps, attribution=None, *, normal_only=False):
    """Return collection blockers and the unchanged legacy absence union."""
    legacy = set(native_gaps) - {'native_producer_unregistered', 'actual_retry_output_and_gpu_release_unverified',
                                'per_check_policy_and_trial_binding_unverified'}
    explained = (set(attribution['file_local_absence_gaps'])
        & {'request_assignment_unobserved', 'request_native_flow_unobserved'}
        if normal_only and attribution and attribution['all_normal_boundaries_observed'] is True else set())
    return sorted(legacy - explained), sorted(legacy)


class KubernetesCandidateRequestControlExecutor:
    name = 'request_termination'
    version = '0.1.0+k8s-candidate-request-control'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None, prepared_validator=None,
                 termination_provider=None):
        if termination_provider is not None and not callable(termination_provider):
            raise ValueError('CANDIDATE_TERMINATION_PROVIDER_INVALID')
        self.cfg, self.runner, self.expected_target_sha256 = cfg, runner, expected_target_sha256
        self._prepared_validator=prepared_validator
        self._termination_provider=termination_provider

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

    def _validate_scope(self, check):
        if check.id not in CHECKS or check.executor != self.name or check.collection_profile != CHECKS[check.id][2]:
            raise ValueError('CANDIDATE_REQUEST_CONTROL_PROFILE_UNSUPPORTED')
        if ((check.id == 'LIF-12') != (self.cfg.get(RETRY_NONOCCURRENCE_OPTION) is True)
                or check.id != 'LIF-12' and RETRY_NONOCCURRENCE_OPTION in self.cfg
                or type(self.cfg.get(NORMAL_ATTEMPT_OPTION, False)) is not bool
                or self.cfg.get(NORMAL_ATTEMPT_OPTION, False) and check.id not in {'LIF-12', 'REQ-12'}
                or set(self.cfg) - {OPTION, NORMAL_ATTEMPT_OPTION, 'target', 'prepared', 'kubectl_binary', 'max_duration_seconds', RETRY_NONOCCURRENCE_OPTION}
                or self.cfg.get(OPTION) is not True):
            raise ValueError('CANDIDATE_REQUEST_CONTROL_MODE_UNSUPPORTED')

    def validate_policy(self, check, values):
        self._validate_scope(check)
        CHECKS[check.id][3](values)

    def prepared_declaration(self, check, env, values):
        self._validate_scope(check)
        if check.id == 'LIF-12':
            retry_declaration(values)
        elif check.id != 'REQ-12' or type(values) is not dict or values:
            raise ValueError('CANDIDATE_REQUEST_DECLARED_POLICY_INVALID')
        prepared = self.prepared_recording()
        args = (env, prepared, CHECKS[check.id][0], self.cfg['prepared'])
        strategy = get_provider(env.engine.name).evidence_contract(
            'candidate_request_control', *(args + (True,) if self.cfg.get(NORMAL_ATTEMPT_OPTION, False) else args))
        if strategy is None:
            raise ValueError('CANDIDATE_REQUEST_PREPARED_UNVERIFIED')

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
        normal_only = self.cfg.get(NORMAL_ATTEMPT_OPTION, False)
        args = (env, prepared, slot, self.cfg['prepared'])
        strategy = get_provider(env.engine.name).evidence_contract(
            'candidate_request_control', *(args + (True,) if normal_only else args))
        transport = KubernetesRequestControlHTTP(target, env, strategy=strategy['http'], runner=self.runner,
            duration=self.cfg.get('max_duration_seconds', 180), binary=self.cfg.get('kubectl_binary', 'kubectl'),
            observe_close_clock=check.id == 'LIF-10')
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
        halted_after_case = None
        halted_reason = None
        for case in strategy['http']['cases']:
            execution = {'stage':'not_entered', 'transport_call_state':'not_called',
                'error_category':None, 'executor_transport_call_elapsed_ns':None}
            trial = {'case_id': case, 'attempted': False, 'normal_shape_verified': False,
                'expected_client_close': False, 'external_request_hmac_sha256': None,
                'execution_trace':execution, 'skip_reason':None, 'skipped_after_case':None}
            trials.append(trial)
            if check.id == 'LIF-10':
                trial['termination_max_delay_ms'] = values['termination_max_delay_ms']
            if not ready:
                trial['skip_reason'] = 'preflight_unavailable'
            elif check.id == 'LIF-10' and halted_after_case is not None:
                trial['skip_reason'] = halted_reason
                trial['skipped_after_case'] = halted_after_case
                missing.append('CANDIDATE_REQUEST_SEQUENCE_HALTED:' + case)
            elif case != 'before' and not normal_before:
                trial['skip_reason'] = 'prior_normal_control_unverified'
            elif case == 'replacement' and not closed:
                trial['skip_reason'] = 'prior_disconnect_control_unverified'
            if trial['skip_reason'] is not None:
                execution['stage'] = 'skipped'
                continue
            try:
                execution['stage'] = 'window_validation'
                if not start <= utcnow() <= end:
                    raise ValueError
                execution['stage'] = 'request_identity'
                trial.update(strategy['fingerprints'](case, token))
                if check.id == 'LIF-10' and case == 'disconnect':
                    execution['stage'] = 'request_digest'
                    fixed = strategy['http']['request'](case, token, transport.api_model,
                        target['engine']['trusted_url'].rstrip('/'))
                    trial['expected_http_request_sha256'] = sha256_hex(canonical_json(fixed))
                trial.update(attempted=True, started_at=utcnow().isoformat())
                execution.update(stage='transport_call', transport_call_state='entered')
                call_started_ns = monotonic_ns()
                try:
                    response = transport.perform(case, token)
                except Exception:
                    execution['transport_call_state'] = 'raised'
                    raise
                else:
                    execution['transport_call_state'] = 'returned'
                finally:
                    execution['executor_transport_call_elapsed_ns'] = monotonic_ns() - call_started_ns
                execution['stage'] = 'response_projection'
                trial.update(response)
                trial['execution_trace'] = execution
                if case == 'before':
                    normal_before = trial['normal_shape_verified']
                if case == 'disconnect':
                    closed = trial['expected_client_close']
                if not (closed if case == 'disconnect' else trial['normal_shape_verified']):
                    missing.append('CANDIDATE_REQUEST_CLIENT_CONTROL_UNVERIFIED:' + case)
                execution['stage'] = 'complete'
            except Exception as exc:
                command_diagnostic = getattr(exc, 'command_diagnostic', None)
                if command_diagnostic is not None:
                    trial['command_diagnostic'] = command_diagnostic
                execution['error_category'] = ('kubernetes_binding_error' if isinstance(exc,KubernetesBindingError)
                    else 'value_error' if isinstance(exc,ValueError) else 'os_error' if isinstance(exc,OSError)
                    else 'other_exception')
                if check.id == 'LIF-10':
                    # A failed client call may already have reached the server.
                    # Preserve its identity; do not add a request on uncertain
                    # transport state or reset the shared transport's latch.
                    halted_after_case = case
                    halted_reason = ('prior_control_setup_unverified' if execution['transport_call_state'] == 'not_called'
                        else 'prior_transport_outcome_unverified')
                missing.append('CANDIDATE_REQUEST_CONTROL_UNAVAILABLE:' + case)
            finally:
                if trial['attempted']:
                    trial['finished_at'] = utcnow().isoformat()
                    if not start <= _time(trial['started_at']) <= _time(trial['finished_at']) <= end:
                        missing.append('CANDIDATE_REQUEST_WINDOW_UNVERIFIED')
            if case == 'disconnect' and closed and strategy['post_disconnect_observation_ms']:
                wait_ms = strategy['post_disconnect_observation_ms']
                wait_started = monotonic_ns()
                sleep(wait_ms / 1000)
                trial['post_disconnect_observation_wait_ns'] = monotonic_ns() - wait_started
        if ready:
            try:
                native = collect(transport, strategy['collection'], target=target, target_sha256=target_sha,
                                 kind='request-identity', diagnostics=missing)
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
            attributable = trial['attempted'] and trial['external_request_hmac_sha256'] is not None
            matched = [row for row in assignments if attributable
                and row['asgi_request_hmac_sha256'] == trial['external_request_hmac_sha256']]
            trial['observed_assignment_count_for_external_id'] = len(matched)
            trial['observed_invocation_hmac_sha256'] = sorted({row['asgi_invocation_hmac_sha256'] for row in matched})
            if prepared['request_identity'][slot].get('native_flow_enabled') is True:
                flow_rows = []
                for recording in ((native or {}).get('projection', {}).get('recordings', []) if attributable else []):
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
        scheduler_scope_gaps = set()
        request_families = []
        retry_observation = None
        collection_attribution = None
        if prepared.get('native_scheduler_flow_integrated') is True:
            physical_inputs = None
            if self._termination_provider is not None:
                if check.id != 'LIF-10':
                    missing.append('CANDIDATE_TERMINATION_PROVIDER_CHECK_SCOPE_INVALID')
                else:
                    try:
                        # Main injects a read-only original/receipt loader, not configuration flags.
                        physical_inputs = self._termination_provider(prepared, native, trials, transport_report)
                    except Exception:
                        missing.append('CANDIDATE_TERMINATION_PROVIDER_INPUT_UNAVAILABLE')
            analysis_args = (prepared, native, trials, slot, transport_report)
            try:
                analysis = get_provider(env.engine.name).evidence_contract('candidate_scheduler_flow_analysis',
                    *analysis_args, *(() if physical_inputs is None else (physical_inputs,)))
            except (ValueError, TypeError):
                if physical_inputs is None: raise
                # Invalid optional input must not erase already collected native originals.
                missing.append('CANDIDATE_TERMINATION_PROVIDER_INPUT_INVALID')
                analysis = get_provider(env.engine.name).evidence_contract('candidate_scheduler_flow_analysis', *analysis_args)
            request_families = analysis.get('request_families', [])
            retry_observation = analysis.get('automatic_retry_observation')
            collection_attribution = analysis.get('normal_collection_attribution')
            for trial in trials:
                case = trial['case_id']
                trial['request_lifetime_evidence'] = analysis.get('request_lifetime_evidence',{}).get(case)
                if 'independent_termination_evidence' in analysis:
                    trial['independent_termination_evidence'] = analysis['independent_termination_evidence'].get(case)
                trial['attempt_output_observations'] = analysis.get('attempt_output_observations', {}).get(case)
                trial['scheduler_flow_candidates'] = analysis['trials'][case]
                trial['passive_resource_boundaries'] = analysis.get('passive_resource_boundaries', {}).get(case)
                if trial.get('expected_attempt_hmac_sha256') is not None:
                    invocation = analysis['trial_invocations'].get(case)
                    trial['attempt_invocation_hmac_sha256'] = invocation
                    trial['native_flow_candidates'] = [
                        row for row in trial.get('native_flow_candidates', [])
                        if invocation is not None and row['assignment_invocation_hmac_sha256'] == [invocation]]
                    if (invocation is not None and prepared['request_identity'][slot].get('native_flow_enabled') is True
                            and not trial['native_flow_candidates']):
                        missing.append('CANDIDATE_REQUEST_FLOW_UNBOUND:' + case)
                if slot == 'lif10' and case == 'disconnect':
                    linked = analysis['disconnect_candidates'].get(case, [])
                    trial['scheduler_disconnect_candidates'] = linked
                    trial['disconnect_boundary_timing'] = analysis.get('disconnect_boundary_timing', {}).get(case)
                    dispatch = analysis['abort_dispatches'].get(case, {'links': [], 'ambiguous': False})
                    trial['tokenizer_scheduler_abort_candidates'] = dispatch['links']
                    if dispatch['ambiguous']:
                        scheduler_scope_gaps.add('CANDIDATE_TOKENIZER_ABORT_DISPATCH_AMBIGUOUS')
                    elif trial['attempted'] and not dispatch['links']:
                        scheduler_scope_gaps.add('CANDIDATE_TOKENIZER_ABORT_DISPATCH_UNBOUND')
                    if trial['attempted'] and not linked:
                        scheduler_scope_gaps.add('CANDIDATE_SCHEDULER_DISCONNECT_CHAIN_UNOBSERVED')
                    elif linked and not any(row['same_batch_forward_candidates'] for row in linked):
                        scheduler_scope_gaps.add('CANDIDATE_SCHEDULER_DISCONNECT_FORWARD_UNBOUND')
            missing.extend(analysis['gaps'])
        native_collection_missing, native_collection_gaps = candidate_native_collection_gaps(
            native_gaps, collection_attribution, normal_only=normal_only)
        forbid_nonuse = None
        nonuse_reader = strategy.get('forbid_nonuse_observation')
        if check.id == 'LIF-12' and normal_only and callable(nonuse_reader):
            forbid_nonuse = nonuse_reader(trials, native, transport_report, transport.source,
                {key: values[key] for key in ('retry_policy_mode', 'retry_limits', 'retry_max_record_delay_ms')},
                collection_attribution)
            if len(trials) == 1:
                trials[0]['forbid_nonuse_observation'] = forbid_nonuse
        missing.extend(native_collection_missing)
        # Preserve legacy rule inputs; only collection status distinguishes an
        # idle file's absence from the source-bound initial request's events.
        gaps = sorted(set(missing) | set(native_collection_gaps) | SCOPE_GAPS[check.id] | scheduler_scope_gaps | {'native_producer_unregistered'})
        summary = {'profile': 'kubernetes-candidate-request-control/1', 'check_id': check.id, 'slot': slot,
            'normal_attempt_observation_only': normal_only,
            'noninitial_controls_planned': len(strategy['http']['cases']) > 1,
            'trials': trials, 'request_family_candidates': request_families,
            'automatic_retry_observation': retry_observation,
            'normal_collection_attribution': collection_attribution,
            'forbid_nonuse_observation': forbid_nonuse,
            'collection_blocking_gaps': sorted(set(missing)),
            'source_before': source_before, 'private_before': private_before,
            'native': native, 'transport': transport_report, 'missing': gaps,
            'native_observation_scope': (native or {}).get('projection', {}).get('observation_scope'),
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
            observations=candidate_request_observations(summary),
            normal_control={'attempted': trials[0]['attempted'], 'succeeded': normal_ok if trials[0]['attempted'] else None,
                'detail': 'Fixed normal/client-close controls and unqualified request assignment metadata only.'},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
            artifacts=artifacts,
            cleanup_errors=cleanup, config={OPTION: True, NORMAL_ATTEMPT_OPTION: normal_only,
                'target_sha256': target_sha, 'prepared_sha256': prepared_sha},
            started_at=started, finished_at=utcnow())
