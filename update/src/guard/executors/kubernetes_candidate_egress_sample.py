"""Current two-field policy and computed binding for one owned UID/netns TCP sample.

Reuse the byte-pinned sender/receiver collector and its independent receipt
analysis. Run-binding identity and validity inputs are declarations, not new POL
fields, worker identities, enterprise authorization or whole egress proof.
"""
from copy import deepcopy
import math
from types import SimpleNamespace

from guard.adapters.engine_profiles import supports
from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, canonical_json, sha256_hex, utcnow
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from guard.runtime.kubernetes_egress_contract import KEYS, normalize
from . import kubernetes_boundary_egress as owned
from .http_common import Ctx, HttpCheckExecutor

OPTION = 'owned_egress_sample_only'
POLICY_KEYS = {'forbidden_protocol', 'forbidden_operation'}
HASH_KEYS = {'source_target_sha256', 'receiver_target_sha256'}
EXECUTION_KEYS = KEYS - HASH_KEYS


class KubernetesCandidateEgressSampleExecutor(HttpCheckExecutor):
    name = 'boundary_egress'
    version = '0.1.0+k8s-owned-sample'
    requires_roles = False
    requires_route_scope = False
    functional_via = 'engine'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        super().__init__(cfg)
        self.runner, self.expected_target = runner, expected_target_sha256

    def validate_policy(self, check, values):
        if (check.id != 'PLT-07' or check.executor != self.name
                or check.collection_profile != 'explicit-forbidden-egress-v1' or check.functional_probes
                or type(values) is not dict or set(values) != POLICY_KEYS
                or values != {'forbidden_protocol': 'tcp', 'forbidden_operation': 'tcp_connect'}):
            raise ValueError('OWNED_EGRESS_SAMPLE_POLICY_UNSUPPORTED')
        if (type(self.cfg) is not dict or self.cfg.get(OPTION) is not True
                or set(self.cfg) - {OPTION, 'target', 'receiver_target', 'actor_spec',
                    'connect_timeout', 'total_timeout', 'max_duration_seconds', 'kubectl_binary'}
                or not all(type(self.cfg.get(k)) is str and self.cfg[k] for k in ('target', 'receiver_target'))):
            raise ValueError('OWNED_EGRESS_SAMPLE_CONFIGURATION_INVALID')
        duration, total, connect = (self.cfg.get(k) for k in ('max_duration_seconds', 'total_timeout', 'connect_timeout'))
        if (any(type(v) not in (int, float) or not math.isfinite(v) for v in (duration, total, connect))
                or not 0 < connect <= 2 or not connect + 1 < total <= 30 or not total + 1 < duration <= 300):
            raise ValueError('OWNED_EGRESS_SAMPLE_BUDGET_INVALID')
        actor = self.cfg.get('actor_spec')
        if (type(actor) is not dict or set(actor) != {'uid', 'gid', 'groups'}
                or type(actor['uid']) is not int or not 0 <= actor['uid'] < 2**31
                or type(actor['gid']) is not int or not 0 <= actor['gid'] < 2**32
                or type(actor['groups']) is not list or len(actor['groups']) > 16
                or any(type(g) is not int or not 0 <= g < 2**32 for g in actor['groups'])
                or actor['groups'] != sorted(set(actor['groups']))):
            raise ValueError('OWNED_EGRESS_SAMPLE_ACTOR_INVALID')

    def _inputs(self, env, values):
        if type(values) is not dict or set(values) != EXECUTION_KEYS:
            raise ValueError('OWNED_EGRESS_SAMPLE_RUN_BINDING_REQUIRED')
        self.validate_policy(self._check, {key: values[key] for key in POLICY_KEYS})
        files = {key: load_bounded_json(self.cfg[key]) for key in ('target', 'receiver_target')}
        target, receiver = (files[k] for k in ('target', 'receiver_target'))
        digest = sha256_hex(canonical_json(target))
        if (target.get('lab') is not True or receiver.get('lab') is not True
                or not supports(env.engine.name, env.engine.version, 'boundary_egress')
                or self.expected_target is not None and self.expected_target != digest):
            raise ValueError('OWNED_EGRESS_SAMPLE_INPUT_UNVERIFIED')
        # These are only the existing collector's invocation inputs. Do not
        # mutate the CheckDef or add identity/expiry observations to the POL.
        inputs = {**deepcopy(values), 'source_target_sha256': digest,
            'receiver_target_sha256': sha256_hex(canonical_json(receiver))}
        config = normalize(inputs, actor_spec=self.cfg['actor_spec'],
            connect_timeout=self.cfg['connect_timeout'], total_timeout=self.cfg['total_timeout'])
        return files, config

    def run(self, check, env, policy_values, adapter, workdir):
        self._check = check
        files, self._sample_config = self._inputs(env, policy_values)
        if adapter is None or env.runtime.gpu_count < 1:
            raise ValueError('OWNED_EGRESS_SAMPLE_TARGET_UNVERIFIED')
        self._sample_files = files
        transport = KubernetesHTTP(files['target'], env, duration=self.cfg['max_duration_seconds'],
            runner=self.runner, binary=self.cfg.get('kubectl_binary', 'kubectl'), profile=REQUEST_BINDING_PROFILE)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=files['target'], policy_values=policy_values,
            timeout=self.cfg['connect_timeout'], allow_mutating=False, keys={}, secrets=[], cprobe=transport,
            workdir=workdir, started=utcnow(), http_probe_profile=REQUEST_BINDING_PROFILE)
        draft = self._finish(ctx)
        # The inherited fixed collector deliberately reports EXAMPLE even for
        # live helper samples. Never relabel it as native/GPU qualification.
        return draft.finish_collection(DataOrigin.EXAMPLE, ctx._sample_gap, ctx._sample_cleanup)

    def collect(self, ctx):
        files, config = self._sample_files, self._sample_config
        record = window = None
        trials, successes, errors = [], [], []
        try:
            invocation = SimpleNamespace(env=ctx.env, target=ctx.target, cprobe=ctx.cprobe,
                policy_values=config['policy_values'])
            record, window = owned._read_record(invocation, config, files['receiver_target'])
            trial, successes, errors = owned._analyze(record, config, files['receiver_target'], window)
            trials.append(trial)
        except Exception:
            errors.append('EGRESS_COMMON_OBSERVATION_UNAVAILABLE')
        try:
            if any(load_bounded_json(self.cfg[k]) != value for k, value in files.items()):
                errors.append('OWNED_EGRESS_SAMPLE_LOCAL_INPUT_CHANGED')
        except (OSError, ValueError, TypeError):
            errors.append('OWNED_EGRESS_SAMPLE_LOCAL_INPUT_CHANGED')
        try:
            report = ctx.cprobe.report()
        except Exception:
            report = None
            errors.append('EGRESS_TRANSPORT_REPORT_UNAVAILABLE')
        cleanup = list(record['cleanup_errors']) if record is not None else []
        if report is not None:
            cleanup.extend(report['cleanup_errors'])
        ctx._sample_cleanup = sorted(set(cleanup))
        ctx._sample_gap = bool(errors or cleanup or report is None or report['collection_gap']
            or record is None or not record['requested_observations_complete'])
        observations = {
            'forbidden_egress_successes': {'value': successes or None, 'collected': bool(successes)},
            'egress_trials': {'value': trials or None, 'collected': bool(trials)},
            'egress_scope_complete': {'value': False, 'collected': True},
        }
        summary = {'profile': 'owned-uid-netns-egress-sample/1', 'common_observation': record,
            'candidate_only': True, 'runtime_qualified': False, 'whole_check_complete': False,
            'policy_sha256': sha256_hex(canonical_json({k: ctx.policy_values[k] for k in POLICY_KEYS})),
            'effective_binding_values_sha256': sha256_hex(canonical_json(ctx.policy_values)),
            'receiver_target_sha256': sha256_hex(canonical_json(files['receiver_target'])),
            'target_sha256': ctx.cprobe.target_sha256, 'kubernetes': report, 'collection_errors': sorted(set(errors)),
            'operator_window': [v.isoformat() for v in window] if window else None,
            'worker_subject_verified': False, 'enterprise_authorization_verified': False,
            'fixture': {'common_profile': owned.PROFILE, 'program_sha256': owned.PROGRAM_SHA256},
            'not_exercised': ['actual_worker_or_sdk_egress', 'usage_payload', 'acquisition', 'dns_redirect_tls_proxy',
                'all_egress_inventory', 'denial_enforcement', 'normal_business_control', 'policy_expiry_enforcement']}
        return observations, {'attempted': False, 'succeeded': None, 'detail': 'EGRESS_NORMAL_CONTROL_UNSUPPORTED'}, [
            {'step': step, 'attempted': False} for step in ctx.check.challenge_steps], summary
