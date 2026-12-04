"""Read-only review of preserved candidate request-control JSON; no engine I/O."""
import argparse
from pathlib import Path

from guard.adapters.sglang_request_identity_collection import observation_scope
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json


def review(document):
    if (type(document) is not dict or document.get('profile') != 'kubernetes-candidate-request-control/1'
            or document.get('slot') not in {'lif10', 'lif12', 'req12'}):
        raise ValueError('REQUEST_CONTROL_REVIEW_INPUT_UNSUPPORTED')
    native = document['native']
    projection = native['projection']
    trials = []
    for trial in document['trials']:
        timing = trial.get('disconnect_boundary_timing') or {}
        trials.append({key: trial.get(key) for key in ('case_id', 'attempted', 'outcome', 'capture_complete',
            'expected_client_close', 'normal_shape_verified', 'observed_assignment_count_for_external_id')}
            | {'native_flow_candidate_count': len(trial.get('native_flow_candidates', [])),
               'scheduler_flow_candidate_count': len(trial.get('scheduler_flow_candidates', [])),
               'scheduler_disconnect_candidate_count': len(trial.get('scheduler_disconnect_candidates', [])),
               'tokenizer_scheduler_abort_candidate_count': len(trial.get('tokenizer_scheduler_abort_candidates', [])),
               'preserved_engine_boundary_samples': [{key: row.get(key) for key in (
                   'kind', 'elapsed_from_engine_disconnect_ns', 'within_declared_delay_from_engine_disconnect',
                   'device_completion_verified', 'allocator_return_verified')}
                   for row in timing.get('boundaries', [])]})
    return {'schema': 'byul-sglang-A-r29-preserved-scope-review/1',
        'check_id': document['check_id'], 'slot': document['slot'],
        'original_native_data_origin': native.get('data_origin'),
        'original_projection_gaps': projection['gaps'], 'original_missing': document['missing'],
        'observation_scope': observation_scope(projection['recordings']), 'trials': trials,
        'transport_cleanup_errors': document['transport']['cleanup_errors'],
        'transport_collection_gap': document['transport']['collection_gap'],
        'derived_analysis_only': True, 'source_or_runtime_requalified': False,
        'original_status_or_gaps_changed': False, 'new_gpu_execution': False,
        'whole_scope_complete': False, 'verdict_promoted': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        raise ValueError('REQUEST_CONTROL_REVIEW_OUTPUT_MUST_BE_NEW')
    with args.input.open('rb') as stream:
        raw = stream.read(8 * 1024**2 + 1)
    document = strict_json(raw, limit=8 * 1024**2)
    result = review(document)
    result['source_file'] = {'path': str(args.input), 'sha256': sha256_hex(raw), 'bytes': len(raw)}
    with args.output.open('xb') as stream:
        stream.write(canonical_json(result))
    print('Preserved scope review written; no runtime qualification or verdict change.')


if __name__ == '__main__':
    main()
