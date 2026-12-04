"""Preserve one update attempt's baseline evidence before switching workloads."""
from pathlib import Path
from tempfile import TemporaryDirectory

from guard.models import Side, canonical_json, sha256_hex, utcnow
from .bundle import _publish_directory, export_bundle
from .integrity import file_sha256


def publish_baseline_checkpoint(store, plan, run_dir, attempt_id, evidence, *, transition_eligible,
                                baseline_transport):
    selected = {item.check_id for item in plan.items if item.selected}
    plan_ref = plan.ref()
    rows = {}
    for item in evidence:
        if (item.side != Side.baseline or item.plan != plan_ref or item.check_id not in selected
                or item.environment != plan.inputs.environments[0] or not item.hash_ok()):
            raise ValueError('BASELINE_CHECKPOINT_EVIDENCE_SCOPE_INVALID')
        if item.execution.attempt_id != attempt_id:
            continue
        if item.check_id in rows:
            raise ValueError('BASELINE_CHECKPOINT_EVIDENCE_SCOPE_INVALID')
        rows[item.check_id] = item
    if not rows:
        raise ValueError('BASELINE_CHECKPOINT_EVIDENCE_UNAVAILABLE')
    missing = sorted(selected - rows.keys())
    output = run_dir / 'baseline-checkpoint'
    with TemporaryDirectory(dir=run_dir, prefix='.baseline-checkpoint-') as temporary:
        staged = Path(temporary) / 'ready'
        staged.mkdir(mode=0o700)
        bundle = staged / 'evidence.zip'
        manifest = export_bundle(store.root, bundle, evidence_refs=tuple(item.ref() for item in rows.values()))
        receipt = {
            'schema': 'guard-update-baseline-checkpoint/1',
            'plan': plan_ref.model_dump(mode='json'), 'environment': plan.inputs.environments[0].model_dump(mode='json'),
            'attempt_id': attempt_id, 'selected_checks': sorted(selected), 'missing_current_attempt_checks': missing,
            'evidence': {check: {'ref': item.ref().model_dump(mode='json'), 'status': item.execution.status.value,
                                'data_origin': item.data_origin.value} for check, item in rows.items()},
            'bundle': {'file': bundle.name, 'sha256': file_sha256(bundle), 'bytes': bundle.stat().st_size,
                       'members': len(manifest['files'])},
            'baseline_target_sha256': baseline_transport.target_sha256,
            'baseline_pods': {role: {key: baseline_transport.binding[role][key]
                                    for key in ('namespace', 'namespace_uid', 'pod', 'pod_uid')}
                              for role in ('engine', 'probe')},
            'candidate_transition_eligible': transition_eligible and not missing,
            'baseline_pod_absence_verified': False, 'gpu_release_verified': False,
        }
        raw = canonical_json(receipt)
        with (staged / 'checkpoint.json').open('xb') as stream:
            stream.write(raw)
        _publish_directory(staged, output)
    return receipt, raw


def publish_baseline_absence(run_dir, checkpoint_raw):
    """Publish the API boundary after the evidence checkpoint and before candidate targets."""
    payload = {'schema': 'guard-update-baseline-absence/1', 'checkpoint_sha256': sha256_hex(checkpoint_raw),
               'observed_at': utcnow().isoformat(), 'baseline_pods_absent': True, 'gpu_release_verified': False}
    raw = canonical_json(payload)
    with TemporaryDirectory(dir=run_dir, prefix='.baseline-absence-') as temporary:
        source = Path(temporary) / 'absence.json'
        source.write_bytes(raw)
        # Link only after the whole record is written, without replacing a prior receipt.
        (run_dir / 'baseline-absence.json').hardlink_to(source)
    return raw
