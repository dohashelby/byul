"""Same-attempt original Guard graph for the existing FILE activity observer.

Source-paired FILE manager decisions and reader/recording intervals are kept
separate from global report absence, sender effects and calibrated clocks.
"""
from copy import deepcopy
from pathlib import Path
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.base import DraftArtifact
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .usage_activity_execution import SavedFileActivityExecutor, file_activity_recipe_files
from .usage_activity_collection import project_activity_packet
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report
from .log_collection import prepare_log_outputs, publish_log_original

ARTIFACT = 'file-activity-selected-scope.json'


def _scope(check, env, policy, plan, prepared, *, attempt_id, target_sha256):
    s = prepared['scope']
    if (check.id != 'OBS-04' or check.executor != 'boundary_egress' or not plan.hash_ok() or plan.inputs.policy != policy.ref()
            or env.ref() not in plan.inputs.environments or not plan.item(check.id).selected
            or plan.item(check.id).check_revision != check.revision or plan.item(check.id).executor != check.executor
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None
            or type(target_sha256) is not str or re.fullmatch('[0-9a-f]{64}', target_sha256) is None
            or s['environment_sha256'] != env.ref().sha256 or s['policy_sha256'] != policy.ref().sha256
            or s['plan_sha256'] != plan.ref().sha256 or s['target_sha256'] != target_sha256
            or s['attempt_sha256'] != sha256_hex(attempt_id.encode())):
        raise ValueError('C_FILE_ACTIVITY_SELECTED_ATTEMPT_CHANGED')
    return {'schema': 'guard-sglang-selected-file-activity/1', 'environment_ref': env.ref().model_dump(mode='json'),
        'policy_ref': policy.ref().model_dump(mode='json'), 'plan_ref': plan.ref().model_dump(mode='json'),
        'check_revision': check.revision, 'attempt_id': attempt_id, 'target_sha256': target_sha256,
        'preparation_sha256': sha256_hex(canonical_json(prepared)),
        'actual_reporting_absence_verified': False, 'independent_clock_verified': False, 'whole_check_verified': False}


def _windows(packet, reviewed):
    rows = []
    for record in reviewed['recordings']:
        summary = record['summary']; accounting = summary['accounting']
        item = next(r for r in packet['files'] if r['name'] == record['name'])
        import base64
        wire = base64.b64decode(item['wire_b64'], validate=True)
        lines = [strict_json(line, limit=16384) for line in wire.splitlines()]
        rows.append({'name': record['name'], 'original_sha256': record['sha256'],
            'recording_interval_ns': [lines[0]['monotonic_ns'], lines[-1]['monotonic_ns']],
            'reader_interval_ns': [packet['started_ns'], packet['finished_ns']],
            'current_process_context_metadata_bound': summary['physical_process_binding_verified'],
            'observed_activity_pair_count': len(summary['pairs']),
            'activity_accounting_consistent': summary['bounded_activity_accounting_consistent'],
            'recording_unavailable': summary['unavailable'], 'accounting': accounting,
            'same_clock_calibration_verified': False})
    return rows


class BoundFileActivityExecutor(SavedFileActivityExecutor):
    version = '0.1.0+sglang-bound-file-activity-originals'

    def __init__(self, config, *, plan, attempt_id, target_sha256):
        super().__init__(deepcopy(config))
        self.plan = deepcopy(plan)
        self.attempt_id, self.target_sha256 = attempt_id, target_sha256

    def _selected(self, check, env, values):
        review, policy, saved_plan = super().prepare(check, env, values)
        if saved_plan.ref() != self.plan.ref():
            raise ValueError('C_FILE_ACTIVITY_SELECTED_PLAN_CHANGED')
        prepared = strict_json(dependency(self.config['prepared'], self.config['prepared_sha256']), limit=65536)
        scope = _scope(check, env, policy, self.plan, prepared,
            attempt_id=self.attempt_id, target_sha256=self.target_sha256)
        return review, policy, saved_plan, scope

    def prepare(self, check, env, values):
        review, policy, saved_plan, _ = self._selected(check, env, values)
        return review, policy, saved_plan

    def run(self, check, env, values, adapter, workdir):
        output = prepare_log_outputs(workdir, [ARTIFACT, 'file-export-activation-review.json'])[ARTIFACT]
        originals = Path(workdir) / 'source-originals'
        if originals.exists() or originals.is_symlink():
            raise ValueError('C_FILE_ACTIVITY_OUTPUT_NOT_FRESH')
        _, _, _, scope = self._selected(check, env, values)
        draft = super().run(check, env, values, adapter, workdir)
        publish_log_original(output, canonical_json(scope))
        draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=output, collector='sglang-bound-file-activity/1'))
        return draft


def bound_file_activity_executor(config, *, plan, attempt_id, target_sha256):
    return BoundFileActivityExecutor(config, plan=plan, attempt_id=attempt_id, target_sha256=target_sha256)


def review_bound_file_activity_report(store, report_ref, evidence_ref):
    report, plan, results = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref); result = _result_for_report(report, results, evd)
    if evd.check_id != 'OBS-04':
        raise ValueError('C_FILE_ACTIVITY_SELECTED_REPORT_CHECK_CHANGED')
    env = store.resolve(evd.environment); policy = store.resolve(plan.inputs.policy)
    from guard.store.packs import get_pack
    check = get_pack(store, plan.inputs.pack).checks['OBS-04']
    prepared_raw, _ = _original(store, evd, 'file-activity-prepared.json', 65536)
    packet_raw, _ = _original(store, evd, 'file-activity-packet.json', 8 * 1024**2)
    review_raw, _ = _original(store, evd, 'file-export-activation-review.json', 2 * 1024**2)
    scope_raw, _ = _original(store, evd, ARTIFACT, 16384)
    prepared = strict_json(prepared_raw, limit=65536); packet = strict_json(packet_raw, limit=8 * 1024**2)
    reviewed = project_activity_packet(packet, prepared, env=env, policy=policy)
    expected = _scope(check, env, policy, plan, prepared,
        attempt_id=evd.execution.attempt_id, target_sha256=prepared['scope']['target_sha256'])
    if (strict_json(scope_raw, limit=16384) != expected or strict_json(review_raw, limit=2 * 1024**2) != reviewed
            or evd.data_origin is not DataOrigin.EXAMPLE or evd.normal_control.attempted
            or evd.normal_control.succeeded is not None or any(c.attempted for c in evd.challenges)
            or set(evd.observations) != {o.key for o in check.required_observations}):
        raise ValueError('C_FILE_ACTIVITY_SELECTED_REPORT_ORIGINAL_CHANGED')
    for key, observation in evd.observations.items():
        if key == 'usage_policy_forbidden':
            if not observation.collected or observation.value is not True:
                raise ValueError('C_FILE_ACTIVITY_SELECTED_SCOPE_UPGRADED')
        elif observation.collected:
            raise ValueError('C_FILE_ACTIVITY_SELECTED_SCOPE_UPGRADED')
    windows = _windows(packet, reviewed)
    return {'schema': 'guard-sglang-bound-file-activity-report/1', 'source_report_ref': report.ref().model_dump(mode='json'),
        'evidence_ref': evd.ref().model_dump(mode='json'), 'original_result_ref': result.ref().model_dump(mode='json'),
        'original_security_verdict': result.verdicts.security.value, 'same_selected_attempt_originals_correlated': True,
        'file_activation_projections': reviewed['file_activation_projections'], 'recording_windows': windows,
        'observed_local_file_activity_usable': bool(windows) and all(w['current_process_context_metadata_bound']
            and w['observed_activity_pair_count'] > 0 and w['activity_accounting_consistent']
            and not w['recording_unavailable'] for w in windows),
        'actual_initial_periodic_report_absence_verified': False, 'actual_sender_verified': False,
        'independent_clock_verified': False, 'all_reporting_paths_observed': False,
        'official_report': False, 'whole_check_verified': False}


def recipe_files():
    return file_activity_recipe_files() | {Path(__file__)}
