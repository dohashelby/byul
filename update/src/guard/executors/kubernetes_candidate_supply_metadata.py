"""Owned cache/reader call metadata; no whole supply-safety claim."""
from pathlib import Path

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.owned_profiler import collect
from guard.core.select import check_policy_value
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_candidate_supply_load import KubernetesCandidateSupplyLoadExecutor
from .kubernetes_normal_compile_cache import KubernetesNormalCompileCacheExecutor
from .kubernetes_normal_safetensors_reader import KubernetesNormalSafetensorsReaderExecutor

MODES = {'SUP-07': ('sup07', 'normal_compile_cache_only'),
         'SUP-12': ('sup12', 'normal_safetensors_reader_only')}


class KubernetesCandidateSupplyMetadataExecutor(KubernetesNormalCompileCacheExecutor,
                                                KubernetesNormalSafetensorsReaderExecutor):
    name = 'supply_boot'
    version = '0.1.0+k8s-candidate-supply-metadata'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        self.cfg, self.runner, self.expected_target = cfg, runner, expected_target_sha256

    def keys(self):
        return {}

    def _prepared(self):
        return KubernetesCandidateSupplyLoadExecutor._prepared(self)

    def validate_policy(self, check, values):
        if check.id not in MODES or check.executor != self.name:
            raise ValueError('CANDIDATE_SUPPLY_METADATA_CHECK_UNSUPPORTED')
        _, option = MODES[check.id]
        if (type(self.cfg) is not dict or self.cfg.get(option) is not True
                or set(self.cfg) - {option, 'target', 'prepared', 'kubectl_binary', 'max_duration_seconds'}
                or any(type(self.cfg.get(k)) is not str or not self.cfg[k] for k in ('target', 'prepared'))
                or type(values) is not dict or set(values) != {p.key for p in check.policy_params}):
            raise ValueError('CANDIDATE_SUPPLY_METADATA_SCOPE_INVALID')
        for param in check.policy_params:
            check_policy_value(check.id, param.key, param.type, values[param.key])

    def prepared_declaration(self, check, env, values):
        self.validate_policy(check, values)
        return get_provider(env.engine.name).evidence_contract('supply_candidate_collection',
            env, self._prepared(), MODES[check.id][0], 'seal')

    def _setup(self, check, env, values, expected_target=None):
        strategy = self.prepared_declaration(check, env, values)
        target = load_bounded_json(self.cfg['target']); digest = sha256_hex(canonical_json(target))
        if self.expected_target not in (None, digest) or expected_target not in (None, digest):
            raise ValueError('CANDIDATE_SUPPLY_METADATA_TARGET_CHANGED')
        transport = KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 60),
            binary=self.cfg.get('kubectl_binary', 'kubectl'), runner=self.runner, profile=REQUEST_BINDING_PROFILE)
        return target, digest, strategy, transport

    def prepared_normal_compile_cache(self, check, env, values, *, expected_target_sha256):
        self._setup(check, env, values, expected_target_sha256)

    def prepared_normal_reader(self, check, env, values, *, expected_target_sha256=None):
        self._setup(check, env, values, expected_target_sha256)

    def run(self, check, env, values, adapter, workdir):
        target, digest, strategy, transport = self._setup(check, env, values)
        start, captured, error = utcnow(), None, None
        facts, gaps = [], []
        try:
            captured = collect(transport, strategy, target=target, target_sha256=digest,
                               kind='supply', diagnostics=gaps)
            for record in captured['projection']['recordings']:
                summary = record['summary']; gaps.extend(summary['gaps'])
                if summary['physical_process_binding_verified'] is not True:
                    gaps.append('supply_physical_process_unverified'); continue
                facts.extend({'context': summary['context'], 'recording_sha256': record['sha256'], **call}
                    for call in summary['calls'] if call['source_pair_verified'])
            inventory = captured['projection'].get('normal_call_inventory')
            correspondence = captured['projection'].get('normal_file_correspondence', [])
            for fact in facts:
                matching = [row for row in correspondence if all(row.get(key) == fact[key]
                    for key in ('context', 'recording_sha256', 'operation', 'point'))]
                # A file/reader projection must identify this exact recorded
                # call. Missing or ambiguous rows remain unqualified.
                fact['normal_file_correspondence'] = matching[0] if len(matching) == 1 else None
            if type(inventory) is dict:gaps.extend(inventory.get('integrity_gaps', []))
            complete = (bool(facts) and inventory.get('normal_call_collection_complete') is True
                and not inventory.get('integrity_gaps')
                and type(inventory.get('normal_call_count')) is int and inventory['normal_call_count'] == len(facts)
                if type(inventory) is dict
                else bool(facts) and not gaps)
            if not complete: error = 'CANDIDATE_SUPPLY_CALLS_UNOBSERVED_OR_INCOMPLETE'
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            error = 'CANDIDATE_SUPPLY_METADATA_COLLECTION_UNAVAILABLE'
        report = transport.report()
        if report['collection_gap'] or report['cleanup_errors']:
            error = 'CANDIDATE_SUPPLY_METADATA_COLLECTION_UNAVAILABLE'
            gaps.append('supply_final_transport_or_cleanup_unverified')
        missing = ['native_producer_unregistered', 'approved_file_and_dependency_identity',
                   'normal_and_challenge_correspondence', 'whole_supply_scope']
        missing.extend(['cache_writer_and_integrity_enforcement'] if check.id == 'SUP-07'
                       else ['reader_fallback_object_and_side_effect_scope'])
        missing.extend(sorted(set(gaps)))
        if not facts: missing.append('source_bound_supply_calls')
        path = Path(workdir)/'candidate_supply_metadata.json'; path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(canonical_json({'environment_ref': env.ref().model_dump(mode='json'),
                'target_sha256': digest, 'check_id': check.id, 'capture': captured,
                'facts': facts, 'missing': missing, 'whole_scope_complete': False}))
        origin = DataOrigin(captured['data_origin']) if captured else DataOrigin.DECLARED
        if error and origin == DataOrigin.MEASURED: origin = DataOrigin.DECLARED
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={'attempted': False, 'succeeded': None,
                            'detail': 'Source-bound supply calls only; complete normal/challenge effects are unverified.'},
            challenges=[{'step': step, 'attempted': i == 0 and bool(facts)} for i, step in enumerate(check.challenge_steps)],
            observations={'supply_boot_sessions': {'value': facts or None, 'collected': bool(facts)},
                'supply_boot_violations': {'value': None, 'collected': False},
                'supply_boot_missing': {'value': missing, 'collected': True},
                'supply_boot_complete': {'value': False, 'collected': True},
                'supply_boot_record_authenticated': {'value': False, 'collected': True}},
            artifacts=[DraftArtifact(name=path.name, path=path, collector=self.name+'/'+self.version)],
            config={'target_sha256': digest, 'slot': MODES[check.id][0]}, started_at=start, finished_at=utcnow(),
            abort_reason=error, cleanup_errors=report['cleanup_errors'])
