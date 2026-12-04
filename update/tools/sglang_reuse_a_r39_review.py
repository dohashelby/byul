"""Bounded R39 A original-to-rule-input review; no verdict or runtime execution."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


COMMITS = {'0.5.22': 'baa9befa381511cd4d56f83980951e5a45fffc6d',
    '0.5.23': '297e54fd105e974cdf401e5b4d20253a22c16f90'}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    path = Path(path)
    with path.open('rb') as stream:
        raw = stream.read(8 * 1024**2 + 1)
    if len(raw) > 8 * 1024**2:
        raise ValueError('R39_REVIEW_JSON_BOUND')
    return json.loads(raw), {'path': str(path), 'sha256': sha(raw), 'bytes': len(raw)}


def file_ref(path):
    path = Path(path)
    digest, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        while chunk := stream.read(1024**2):
            size += len(chunk)
            if size > 128 * 1024**2:
                raise ValueError('R39_REVIEW_ARCHIVE_BOUND')
            digest.update(chunk)
    return {'path': str(path), 'sha256': digest.hexdigest(), 'bytes': size}


def review(assignment_path, round_root, git_dir):
    assignment, assignment_ref = read(assignment_path)
    summary, summary_ref = read(round_root / 'summary.json')
    stopped, stopped_ref = read(round_root / 'aws-stop-final.json')
    if (assignment['cycle_id'] != 'R39' or assignment['role'] != 'A'
            or summary['round'] != 'R39-abc' or summary['both_instances_stopped'] is not True
            or any(stopped['instances'][side]['state'] != 'stopped' for side in ('control', 'worker'))
            or assignment['source_manifest_sha256'] != summary['source_manifest_sha256']):
        raise ValueError('R39_CLOSED_MATCHED_SCOPE_REQUIRED')
    rows, original_refs, archives = [], [], []
    for side in ('baseline', 'candidate'):
        archive = file_ref(round_root / side / 'evidence.zip')
        if archive['sha256'] != summary['sides'][side]['archive_sha256']:
            raise ValueError('R39_ARCHIVE_HASH_MISMATCH')
        archives.append(archive)
    for assigned in assignment['rows']:
        if not assigned.get('r39'):
            continue
        check, side, version = (assigned[key] for key in ('check_id', 'side', 'version'))
        if check not in {'LIF-12', 'REQ-08'} or version not in COMMITS:
            raise ValueError('R39_A_SELECTED_SCOPE_CHANGED')
        originals = {}
        for name, reference in assigned['r39']['raw_evidence'].items():
            original, actual = read(reference['path'])
            if actual['sha256'] != reference['sha256']:
                raise ValueError('R39_ORIGINAL_HASH_MISMATCH')
            originals[name] = original
            original_refs.append(actual)
        official, = [row for row in summary['sides'][side]['rows'] if row['check_id'] == check]
        filename = 'request-control.json' if check == 'LIF-12' else 'input-fields-candidate.json'
        original = originals[filename]
        expected, = [item for item in official['artifacts'] if item['name'] == filename]
        source = assigned['r39']['raw_evidence'][filename]
        if source['sha256'] != expected['sha256']:
            raise ValueError('R39_SUMMARY_ARTIFACT_MISMATCH')
        result = {'check_id': check, 'side': side, 'version': version, 'source_artifact': source,
            'execution': official['status'], 'origin': official['origin'], 'new_official_verdict': False}
        normalized = official['normalized_observations']
        if check == 'LIF-12':
            nonuse = original['forbid_nonuse_observation']
            steps = normalized['activation_steps']['value']
            same = (len(steps) == 1 and steps[0].get('forbid_nonuse_observation') == nonuse
                and original['trials'][0]['forbid_nonuse_observation'] == nonuse)
            if not same:
                raise ValueError('R39_NONUSE_RULE_INPUT_MISMATCH')
            result.update(forbid_nonuse_observation=nonuse, original_to_rule_input_identical=True,
                activation_scope_complete_value=normalized['activation_scope_complete']['value'],
                collection_blocking_gaps=original['collection_blocking_gaps'],
                source_bound_stages=original['normal_collection_attribution']['stages'],
                same_normal_request_is_whole_retry_nonuse=False)
        else:
            normalized_trials = [trial for group in normalized['reused_input_trials']['value'] for trial in group['trials']]
            if (len(normalized_trials) != len(original['analysis']['trials'])
                    or any(sum(item == trial for item in normalized_trials) != 1 for trial in original['analysis']['trials'])):
                raise ValueError('R39_INPUT_RULE_INPUT_MISMATCH')
            model_path = 'sglang/srt/models/qwen2_5_vl.py'
            model_source = subprocess.check_output(['git', '--git-dir', str(git_dir), 'show',
                COMMITS[version] + ':python/' + model_path])
            model_sha = sha(model_source)
            trials = []
            for trial in original['analysis']['trials']:
                models = (trial.get('normal_input_transfer') or {}).get('model_runner_input_candidates', [])
                calls = []
                for model in models:
                    code = model.get('selected_model_code') or {}
                    calls.append({'runner_operation': model['operation'], 'selected_code_status': code.get('status'),
                        'source_sha256': code.get('source_sha256'), 'source_bytes': code.get('source_bytes'),
                        'code_sha256': code.get('code_sha256'), 'python_call_count': len(code.get('python_calls', [])),
                        'observed_model_source_matches_fixed_engine_tag': code.get('source_sha256') == model_sha,
                        'source_reference_bindings': model['selected_python_forward_bindings'],
                        'original_eager_load_record_present': bool(model.get('eager_load_candidates')),
                        'actual_device_or_approved_weight_revision_verified': False})
                trials.append({'field_index': trial['field_index'], 'phase': trial['phase'],
                    'normal_native_request_hmac_sha256': trial.get('normal_native_rid_hmac_sha256'),
                    'validation_create_object_correspondence': trial['validation_create_object_correspondence'],
                    'model_calls': calls})
            result.update(normal_trials=trials, original_to_rule_input_identical=True,
                fixed_engine_model_source={'commit': COMMITS[version], 'path': model_path,
                    'sha256': model_sha, 'bytes': len(model_source)},
                approved_weight_revision_or_device_consumption_inferred=False,
                actual_worker_consumption_verified=original['analysis']['actual_worker_consumption_verified'],
                final_code_identity_verified=original['analysis']['final_code_identity_verified'])
        rows.append(result)
    if len(rows) != 4 or len({(row['check_id'], row['version']) for row in rows}) != 4:
        raise ValueError('R39_A_FOUR_SELECTED_ROWS_REQUIRED')
    return {'schema': 'byul-R39-A-original-to-rule-input-review/1', 'cycle_id': 'R39',
        'assignment': assignment_ref, 'summary': summary_ref, 'stop_report': stopped_ref,
        'source_manifest_sha256': summary['source_manifest_sha256'], 'rows': rows,
        'verified_original_refs': original_refs, 'verified_archives': archives,
        'originals_or_EVD_RES_policy_modified': False, 'new_engine_or_GPU_run': False,
        'historical_or_later_eager_records_filled_in': False, 'official_qualification_promoted': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assignment', type=Path, required=True)
    parser.add_argument('--round-root', type=Path, required=True)
    parser.add_argument('--local-git-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = review(args.assignment, args.round_root, args.local_git_dir)
    with args.output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print('Four original A rows matched rule inputs; no verdict or runtime execution.')


if __name__ == '__main__':
    main()
