"""Read closed R40 REQ-08 evidence; preserve qualifications and all originals."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


COMMITS = {'0.5.22': 'baa9befa381511cd4d56f83980951e5a45fffc6d',
    '0.5.23': '297e54fd105e974cdf401e5b4d20253a22c16f90'}


def reference(path, limit=128 * 1024**2):
    path = Path(path)
    digest, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        while chunk := stream.read(1024**2):
            size += len(chunk)
            if size > limit:
                raise ValueError('R40_REVIEW_FILE_BOUND')
            digest.update(chunk)
    return {'path': str(path), 'sha256': digest.hexdigest(), 'bytes': size}


def read(path):
    ref = reference(path, 8 * 1024**2)
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != ref['sha256']:
        raise ValueError('R40_REVIEW_SOURCE_CHANGED')
    return json.loads(raw), ref


def review(assignment_path, round_root, git_dir):
    assignment, assigned_ref = read(assignment_path)
    summary, summary_ref = read(round_root / 'summary.json')
    stopped, stop_ref = read(round_root / 'aws-stop-independent.json')
    if (assignment['cycle_id'] != 'R40' or assignment['role'] != 'A'
            or summary['round'] != 'R40-abc' or summary['both_instances_stopped'] is not True
            or len(stopped['instances']) != 2
            or any(item['state'] != 'stopped' for item in stopped['instances'])
            or assignment['source_manifest_sha256'] != summary['source_manifest_sha256']):
        raise ValueError('R40_CLOSED_MATCHED_SCOPE_REQUIRED')
    rows, originals, archives = [], [], []
    for side in ('baseline', 'candidate'):
        archive = reference(round_root / side / 'evidence.zip')
        if archive['sha256'] != summary['sides'][side]['archive_sha256']:
            raise ValueError('R40_ARCHIVE_HASH_MISMATCH')
        archives.append(archive)
    for assigned in assignment['rows']:
        if not assigned.get('r40'):
            continue
        check, side, version = (assigned[key] for key in ('check_id', 'side', 'version'))
        if check != 'REQ-08' or version not in COMMITS:
            raise ValueError('R40_A_SELECTED_SCOPE_CHANGED')
        sources = {}
        for name, ref in assigned['r40']['raw_evidence'].items():
            sources[name], actual = read(ref['path'])
            if actual['sha256'] != ref['sha256']:
                raise ValueError('R40_ORIGINAL_HASH_MISMATCH')
            originals.append(actual)
        original = sources['input-fields-candidate.json']
        official, = [row for row in summary['sides'][side]['rows'] if row['check_id'] == check]
        expected, = [item for item in official['artifacts'] if item['name'] == 'input-fields-candidate.json']
        source = assigned['r40']['raw_evidence']['input-fields-candidate.json']
        if source['sha256'] != expected['sha256']:
            raise ValueError('R40_SUMMARY_ARTIFACT_MISMATCH')
        normalized = official['normalized_observations']
        normalized_trials = [trial for group in normalized['reused_input_trials']['value'] for trial in group['trials']]
        trials = original['analysis']['trials']
        if (len(trials) != 4 or len(normalized_trials) != len(trials)
                or any(sum(item == trial for item in normalized_trials) != 1 for trial in trials)):
            raise ValueError('R40_INPUT_RULE_INPUT_MISMATCH')
        model_path = 'python/sglang/srt/models/qwen2_5_vl.py'
        raw = subprocess.check_output(['git', '--git-dir', str(git_dir), 'show', COMMITS[version] + ':' + model_path])
        model_sha = hashlib.sha256(raw).hexdigest()
        slots = []
        for trial in trials:
            models = trial['normal_input_transfer']['model_runner_input_candidates']
            calls = []
            for model in models:
                code = model.get('selected_model_code') or {}
                joined = [item for item in model.get('selected_python_forward_bindings', {}).get('candidates', [])
                    if item.get('unique_eager_return_arguments_observed') is True]
                calls.append({'runner_operation': model['operation'], 'source_sha256': code.get('source_sha256'),
                    'observed_model_source_matches_fixed_engine_tag': code.get('source_sha256') == model_sha,
                    'eager_return_pairs': len(model.get('eager_load_candidates', [])),
                    'joined_to_selected_python': len(joined),
                    'join_source_references': [{'runner': item['runner_source_reference'],
                        'eager': [candidate['source_reference'] for candidate in item['eager_load_to_python_candidates']]}
                        for item in joined],
                    'actual_copy_or_device_or_approved_revision_verified': False})
            slots.append({'field_index': trial['field_index'], 'phase': trial['phase'],
                'validation_create_object_correspondence': trial['validation_create_object_correspondence'], 'calls': calls})
        rows.append({'check_id': check, 'side': side, 'version': version, 'execution': official['status'],
            'origin': official['origin'], 'source_artifact': source, 'original_to_rule_input_identical': True,
            'fixed_model_source': {'commit': COMMITS[version], 'path': model_path, 'sha256': model_sha},
            'normal_slots': slots, 'actual_worker_consumption_verified': original['analysis']['actual_worker_consumption_verified'],
            'final_code_identity_verified': original['analysis']['final_code_identity_verified'],
            'same_normal_slots_are_a_new_GPU_candidate': False, 'new_official_verdict': False})
    if len(rows) != 2 or len({row['version'] for row in rows}) != 2:
        raise ValueError('R40_A_TWO_SELECTED_ROWS_REQUIRED')
    return {'schema': 'byul-R40-A-original-review/1', 'cycle_id': 'R40', 'assignment': assigned_ref,
        'summary': summary_ref, 'stop_report': stop_ref, 'source_manifest_sha256': summary['source_manifest_sha256'],
        'rows': rows, 'verified_original_refs': originals, 'verified_archives': archives,
        'first_zero_check_boot_or_other_cycles_mixed': False, 'official_qualification_promoted': False,
        'originals_policy_or_EVD_RES_modified': False, 'new_runtime_or_GPU_execution': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assignment', required=True, type=Path)
    parser.add_argument('--round-root', required=True, type=Path)
    parser.add_argument('--local-git-dir', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = review(args.assignment, args.round_root, args.local_git_dir)
    with args.output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print('Two closed R40 rows and four normal slots each matched rule inputs; no qualification change.')


if __name__ == '__main__':
    main()
