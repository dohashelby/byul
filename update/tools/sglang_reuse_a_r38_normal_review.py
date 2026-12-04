"""Read-only R38 A artifact review; never creates official evidence or verdicts."""
import argparse
import hashlib
import json
from pathlib import Path

from guard.adapters.sglang_input_field_control import _selected_python_forward_bindings
from guard.adapters.sglang_scheduler_flow_analysis import _source_reference


def read(path):
    path = Path(path)
    with path.open('rb') as stream:
        raw = stream.read(8 * 1024**2 + 1)
    if len(raw) > 8 * 1024**2:
        raise ValueError('ROLE_REVIEW_INPUT_BOUND')
    return json.loads(raw), {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw)}


def review(assignment):
    assigned, assignment_ref = read(assignment)
    if assigned['cycle_id'] != 'R38' or assigned['role'] != 'A':
        raise ValueError('R38_A_ASSIGNMENT_REQUIRED')
    rows, verified = [], []
    names = {'REQ-05': 'model-selection-candidate.json', 'REQ-08': 'input-fields-candidate.json',
        'SUP-08': 'input-fields-candidate.json', 'LIF-12': 'request-control.json', 'REQ-12': 'request-control.json'}
    for row in assigned['rows']:
        check = row['check_id']
        if check not in names or not row.get('r38'):
            continue
        originals = {}
        for name, reference in row['r38']['raw_evidence'].items():
            original, actual = read(reference['path'])
            if actual['sha256'] != reference['sha256']:
                raise ValueError('R38_ORIGINAL_HASH_MISMATCH')
            originals[name] = original
            verified.append(actual)
        source = row['r38']['raw_evidence'][names[check]]
        original = originals[names[check]]
        result = {'side': row['side'], 'version': row['version'], 'check_id': check, 'source_artifact': source,
            'original_execution': row['r38']['status'], 'original_origin': row['r38']['origin'],
            'original_full_qualification': False, 'new_official_verdict': False}
        if check in {'LIF-12', 'REQ-12'}:
            result.update(collection_blocking_gaps=original['collection_blocking_gaps'],
                normal_collection_attribution=original['normal_collection_attribution'],
                normal_attempts=[{key: trial[key] for key in ('case_id', 'outcome', 'capture_complete',
                    'attempt_invocation_hmac_sha256', 'observed_assignment_count_for_external_id',
                    'attempt_output_observations')} for trial in original['trials']],
                automatic_retry_verified=original['automatic_retry_verified'],
                late_output_delivery_verified=original['late_output_delivery_verified'])
        elif check == 'REQ-05':
            result.update(source_bound_worker_forward_return_count=original['analysis']['source_bound_worker_forward_return_count'],
                normal_trials=[{key: trial[key] for key in ('phase', 'assignment_return_count',
                    'selector_return_count', 'request_bound_configured_worker_candidates')}
                    for trial in original['analysis']['trials']],
                final_model_identity_verified=original['final_model_identity_verified'],
                principal_identity_verified=original['principal_identity_verified'])
        else:
            trials, boundaries = [], []
            for trial in original['analysis']['trials']:
                transfer = trial.get('normal_input_transfer') or {}
                trials.append({'field_index': trial['field_index'], 'phase': trial['phase'],
                    'normal_native_rid_hmac_sha256': trial.get('normal_native_rid_hmac_sha256'),
                    'validation_create_object_correspondence': trial['validation_create_object_correspondence'],
                    'input_transfer_observed': bool(transfer),
                    'model_runner_count': len(transfer.get('model_runner_input_candidates', []))})
            for recording in original['native']['projection']['recordings']:
                summary = recording['summary']
                if not summary['physical_process_binding_verified']:
                    continue
                for call in summary['calls']:
                    if call['point'] != 'ModelRunner.forward' or call['phase'] != 'RETURN' or not call['source_pair_verified']:
                        continue
                    reference = _source_reference(recording, call_seq=call['call_seq'], return_seq=call['return_seq'])
                    linked = {**call, 'candidate_process_context': summary['context'], 'source_reference': reference}
                    boundaries.append({'operation': call['operation'], 'source_reference': reference,
                        'native_request_hmac_sha256': call['state']['native_request_hmac_sha256'],
                        'selected_python_forward_bindings_reanalysis': _selected_python_forward_bindings(linked)})
            result.update(normal_trials=trials, model_boundaries=boundaries,
                actual_worker_consumption_verified=original['analysis']['actual_worker_consumption_verified'],
                final_code_identity_verified=original['analysis']['final_code_identity_verified'],
                note='Original status preserved. Absent REQ-08 Python observations cannot be reconstructed. '
                    'SUP-08 Python argument differences do not prove device/content/revision equivalence.')
        rows.append(result)
    if len(rows) != 10 or len({(row['check_id'], row['version']) for row in rows}) != 10:
        raise ValueError('R38_A_EXPECTED_TEN_EXECUTED_ROWS')
    return {'schema': 'byul-R38-A-normal-original-review/1', 'rows': rows, 'verified_original_refs': verified,
        'source_manifest_sha256': assigned['source_manifest_sha256'], 'assignment': assignment_ref,
        'old_results_modified': False, 'new_GPU_run': False, 'normal_smoke_merged_into_direct_trial': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assignment', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = review(args.assignment)
    with args.output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print('Re-read ten scoped rows; original hashes checked; no official evidence or verdict created.')


if __name__ == '__main__':
    main()
