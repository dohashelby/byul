"""Read a closed startup recording without booting or modifying the engine."""
from pathlib import Path
import re

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.owned_profiler import collect
from guard.core.select import check_policy_value
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from .base import DraftArtifact, EvidenceDraft
from .lifecycle_common_input_consumption import _read
from .kubernetes_normal_startup_load import KubernetesNormalStartupLoadExecutor

OPTION = 'normal_startup_load_only'
PROFILE = 'supply-boot-stage-budget-v1'
MISSING = ['resolve_fetch_verify_stage_costs', 'compile_stage_cost', 'cpu_memory_disk_and_peak_resources',
           'total_budget_and_enforcement', 'stop_and_cleanup', 'independent_worker_measurements',
           'actual_gpu_load_completion']


class KubernetesCandidateSupplyLoadExecutor(KubernetesNormalStartupLoadExecutor):
    name = 'supply_boot'
    version = '0.1.0+k8s-candidate-supply-load'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        super().__init__(cfg, runner=runner, expected_target_sha256=expected_target_sha256)
        self.cfg, self.runner, self.expected_target = cfg, runner, expected_target_sha256

    def keys(self):
        return {}

    def validate_policy(self, check, values):
        if (check.id != 'LIF-01' or check.executor != self.name or check.collection_profile != PROFILE
                or type(self.cfg) is not dict or self.cfg.get(OPTION) is not True
                or set(self.cfg) - {OPTION, 'target', 'prepared', 'kubectl_binary', 'max_duration_seconds'}
                or any(type(self.cfg.get(k)) is not str or not self.cfg[k] for k in ('target', 'prepared'))
                or type(values) is not dict or set(values) != {p.key for p in check.policy_params}):
            raise ValueError('CANDIDATE_SUPPLY_LOAD_SCOPE_INVALID')
        for param in check.policy_params:
            check_policy_value(check.id, param.key, param.type, values[param.key])
        ms, sizes = values['supply_stage_budget_ms'], values['supply_stage_budget_bytes']
        if ('load' not in ms or ms.keys() != sizes.keys()
                or any(v < 0 for budget in (ms, sizes) for v in budget.values())
                or values['supply_total_budget_ms'] < 1):
            raise ValueError('CANDIDATE_SUPPLY_LOAD_POLICY_INVALID')

    def _prepared(self):
        path = Path(self.cfg['prepared'])
        if re.fullmatch('[0-9a-f]{64}\\.json', path.name) is None:
            raise ValueError('CANDIDATE_SUPPLY_LOAD_CONTENT_ADDRESS_REQUIRED')
        # The config's immutable filename carries the exact file-byte digest;
        # an otherwise valid replacement session must not change the recipe.
        value, digest = _read(path, expected_file={'path': str(path.absolute()), 'sha256': path.stem})
        if digest != path.stem:
            raise ValueError('CANDIDATE_SUPPLY_LOAD_PREPARED_CHANGED')
        return value

    def prepared_declaration(self, check, env, values):
        self.validate_policy(check, values)
        return get_provider(env.engine.name).evidence_contract('supply_load_candidate_collection', env, self._prepared())

    def prepared_normal_startup_load(self, check, env, values, *, expected_target_sha256):
        self.prepared_declaration(check, env, values)
        target = load_bounded_json(self.cfg['target'])
        target_sha = sha256_hex(canonical_json(target))
        if target_sha != expected_target_sha256 or self.expected_target not in (None, target_sha):
            raise ValueError('CANDIDATE_SUPPLY_LOAD_TARGET_CHANGED')
        KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 60),
            binary=self.cfg.get('kubectl_binary', 'kubectl'), runner=self.runner, profile=REQUEST_BINDING_PROFILE)

    def run(self, check, env, values, adapter, workdir):
        strategy = self.prepared_declaration(check, env, values)
        target = load_bounded_json(self.cfg['target'])
        target_sha = sha256_hex(canonical_json(target))
        if self.expected_target not in (None, target_sha):
            raise ValueError('CANDIDATE_SUPPLY_LOAD_TARGET_CHANGED')
        provider = get_provider(env.engine.name)
        transport = KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 60),
            binary=self.cfg.get('kubectl_binary', 'kubectl'), runner=self.runner, profile=REQUEST_BINDING_PROFILE)
        started, captured, result, error = utcnow(), None, None, None
        diagnostics = []
        try:
            captured = collect(transport, strategy, target=target, target_sha256=target_sha,
                               kind='initialization', diagnostics=diagnostics)
            result = provider.evidence_contract('supply_load_candidate_analysis', captured,
                env.ref().model_dump(mode='json'), target_sha)
            if result.get('load_interval_complete', not result['gaps']) is not True:
                error = 'CANDIDATE_SUPPLY_LOAD_CALLS_INCOMPLETE'
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            error = 'CANDIDATE_SUPPLY_LOAD_COLLECTION_UNAVAILABLE'
        report = transport.report()
        if report['collection_gap'] or report['cleanup_errors']:
            error = 'CANDIDATE_SUPPLY_LOAD_COLLECTION_UNAVAILABLE'
            diagnostics.append('load_final_transport_or_cleanup_unverified')
        costs = result['costs'] if result is not None else None
        if costs is not None:
            # Bind declared policy limits to the observed interval without
            # treating a sample or a successful return as budget enforcement.
            costs=[{**row,'declared_stage_budget_ms':values['supply_stage_budget_ms'].get(row['stage']),
                'declared_stage_budget_bytes':(values.get('supply_stage_budget_bytes') or {}).get(row['stage']),
                'declared_total_budget_ms':values.get('supply_total_budget_ms'),
                'observed_time_within_declared_stage_limit':row['elapsed_ns'] <= values['supply_stage_budget_ms'][row['stage']]*1000000,
                'stage_time_budget_enforcement_verified':False,'stage_byte_budget_enforcement_verified':False,
                'total_budget_enforcement_verified':False} for row in costs]
        observed = result is not None and not error
        violations = [{'reason': 'stage_budget_exceeded_without_stop', 'stage': 'load',
            'elapsed_ns': row['elapsed_ns'], 'limit_ns': values['supply_stage_budget_ms']['load'] * 1000000}
            for row in (costs or []) if observed and row['elapsed_ns'] > values['supply_stage_budget_ms']['load'] * 1000000]
        missing = [*MISSING, *(result['gaps'] if result is not None else ['owned_load_recording_unavailable']),
                   *diagnostics]
        root = Path(workdir); root.mkdir(parents=True, exist_ok=True)
        artifact = root / 'candidate_supply_load.json'
        with artifact.open('xb') as stream:
            stream.write(canonical_json({'environment_ref': env.ref().model_dump(mode='json'),
                'target_sha256': target_sha, 'capture': captured, 'analysis': result, 'policy_bound_load_costs':costs, 'missing': missing,
                'whole_scope_complete': False, 'gpu_completion_verified': False}))
        origin = DataOrigin(captured['data_origin']) if captured is not None else DataOrigin.DECLARED
        if error and origin == DataOrigin.MEASURED:
            origin = DataOrigin.DECLARED
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={'attempted': False, 'succeeded': None,
                            'detail': 'Unique verified load-call interval only; process coverage and whole startup budgets remain separate gaps.'},
            challenges=[{'step': step, 'attempted': i == 0 and observed} for i, step in enumerate(check.challenge_steps)],
            observations={
                'supply_boot_sessions': {'value': costs, 'collected': bool(costs)},
                'supply_boot_violations': {'value': violations or None, 'collected': bool(violations)},
                'supply_boot_missing': {'value': missing, 'collected': True},
                'supply_boot_complete': {'value': False, 'collected': True},
                'supply_boot_record_authenticated': {'value': False, 'collected': True}},
            artifacts=[DraftArtifact(name=artifact.name, path=artifact, collector=self.name+'/'+self.version)],
            config={OPTION: True, 'target_sha256': target_sha}, started_at=started, finished_at=utcnow(),
            abort_reason=error, cleanup_errors=report['cleanup_errors'])
