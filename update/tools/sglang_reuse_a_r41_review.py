"""Closed R41 A original-to-rule-input comparison, without rejudging evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

COMMITS = {'0.5.22':'baa9befa381511cd4d56f83980951e5a45fffc6d',
    '0.5.23':'297e54fd105e974cdf401e5b4d20253a22c16f90'}


def reference(path, limit=128 * 1024**2):
    path = Path(path)
    digest, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        while chunk := stream.read(1024**2):
            size += len(chunk)
            if size > limit: raise ValueError('R41_REVIEW_FILE_BOUND')
            digest.update(chunk)
    return {'path':str(path),'sha256':digest.hexdigest(),'bytes':size}


def read(path):
    ref = reference(path, 8 * 1024**2)
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != ref['sha256']:
        raise ValueError('R41_REVIEW_SOURCE_CHANGED')
    return json.loads(raw), ref


def review(assignment_path, round_root, git_dir):
    assignment, assigned_ref = read(assignment_path)
    summary, summary_ref = read(round_root / 'summary.json')
    stop, stop_ref = read(round_root / 'aws-stop-independent.json')
    if (assignment['cycle_id'] != 'R41' or assignment['role'] != 'A'
            or summary['round'] != 'R41-abc' or summary['both_instances_stopped'] is not True
            or len(stop['instances']) != 2 or any(x['state'] != 'stopped' for x in stop['instances'])
            or summary['source_manifest_sha256'] != assignment['source_manifest_sha256']):
        raise ValueError('R41_CLOSED_MATCHED_SCOPE_REQUIRED')
    rows, originals, archives = [], [], []
    for side in ('baseline', 'candidate'):
        ref = reference(round_root / side / 'evidence.zip')
        if ref['sha256'] != summary['sides'][side]['archive_sha256']:
            raise ValueError('R41_ARCHIVE_HASH_MISMATCH')
        archives.append(ref)
    for assigned in assignment['rows']:
        if not assigned.get('r41'): continue
        check, side, version = (assigned[k] for k in ('check_id','side','version'))
        if check not in {'REQ-05','REQ-08','SUP-08'} or version not in COMMITS:
            raise ValueError('R41_A_SELECTED_SCOPE_CHANGED')
        sources = {}
        for name, ref in assigned['r41']['raw_evidence'].items():
            sources[name], actual = read(ref['path'])
            if actual['sha256'] != ref['sha256']: raise ValueError('R41_ORIGINAL_HASH_MISMATCH')
            originals.append(actual)
        official, = [r for r in summary['sides'][side]['rows'] if r['check_id'] == check]
        name = 'model-selection-candidate.json' if check == 'REQ-05' else 'input-fields-candidate.json'
        artifact = assigned['r41']['raw_evidence'][name]
        expected, = [r for r in official['artifacts'] if r['name'] == name]
        if artifact['sha256'] != expected['sha256']: raise ValueError('R41_SUMMARY_ARTIFACT_MISMATCH')
        original = sources[name]
        trials = original['analysis']['trials']
        normalized = official['normalized_observations']
        if check == 'REQ-05':
            received = normalized['model_use_trials']['value']
            expected_count = 2
        elif check == 'SUP-08':
            received = normalized['code_selection_trials']['value']
            expected_count = 4
        else:
            received = [t for group in normalized['reused_input_trials']['value'] for t in group['trials']]
            expected_count = 4
        if (len(trials) != expected_count or len(received) != len(trials)
                or any(sum(item == trial for item in received) != 1 for trial in trials)):
            raise ValueError('R41_ORIGINAL_RULE_INPUT_MISMATCH')
        model_path = 'python/sglang/srt/models/qwen2_5_vl.py'
        raw = subprocess.check_output(['git','--git-dir',str(git_dir),'show',COMMITS[version]+':'+model_path])
        model_sha = hashlib.sha256(raw).hexdigest()
        slots = []
        for trial in trials:
            if check == 'REQ-05':
                models = trial['request_bound_configured_worker_candidates']
                calls = [{'runner_source_reference':x['runner_source_reference'],
                    'native_request_hmac_sha256':x['native_request_hmac_sha256'],
                    'selected_python_sources':x['selected_python_source_candidates'],
                    'all_selected_source_matches_fixed_engine_tag': all(y['source_sha256'] == model_sha
                        for y in x['selected_python_source_candidates']),
                    'new_B_reference_receipt_present_in_original':bool(x.get('existing_supply_model_reference_candidates')),
                    'approved_loaded_revision_verified':x['loaded_model_revision_verified'],
                    'actual_device_verified':x['device_execution_verified']} for x in models]
            else:
                models = trial['normal_input_transfer']['model_runner_input_candidates']
                calls = [{'runner_source_reference':x['selected_python_forward_bindings']['candidates'][0]['runner_source_reference']
                        if x['selected_python_forward_bindings']['candidates'] else None,
                    'eager_return_pairs':len(x['eager_load_candidates']),
                    'joined_selected_python_pairs':sum(y.get('unique_eager_return_arguments_observed') is True
                        for y in x['selected_python_forward_bindings']['candidates']),
                    'selected_source_matches_fixed_engine_tag':x['selected_model_code']['source_sha256'] == model_sha,
                    'actual_device_verified':x['device_execution_verified']} for x in models]
            slots.append({'phase':trial['phase'],'field_index':trial.get('field_index'),'calls':calls})
        rows.append({'check_id':check,'side':side,'version':version,'execution':official['status'],
            'origin':official['origin'],'original_artifact':artifact,'original_to_rule_input_identical':True,
            'fixed_engine_model_source':{'commit':COMMITS[version],'path':model_path,'sha256':model_sha},
            'normal_slots':slots,'whole_scope_qualified_by_this_review':False,
            'new_reference_or_revision_fields_reconstructed':False,'new_official_verdict':False})
    if len(rows) != 6 or len({(x['check_id'],x['version']) for x in rows}) != 6:
        raise ValueError('R41_A_SIX_SELECTED_ROWS_REQUIRED')
    return {'schema':'byul-R41-A-original-review/1','cycle_id':'R41','assignment':assigned_ref,
        'summary':summary_ref,'independent_stop':stop_ref,'source_manifest_sha256':summary['source_manifest_sha256'],
        'verified_original_refs':originals,'verified_archives':archives,'rows':rows,
        'other_versions_cycles_or_new_fields_mixed':False,'original_or_EVD_RES_policy_modified':False,
        'new_runtime_execution_or_qualification':False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assignment',type=Path,required=True)
    parser.add_argument('--round-root',type=Path,required=True)
    parser.add_argument('--local-git-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    result = review(args.assignment,args.round_root,args.local_git_dir)
    with args.output.open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(result,stream,ensure_ascii=False,indent=2)
        stream.write('\n')
    print('Six closed R41 A rows/14 original refs/two archives matched; no rejudged qualification.')


if __name__ == '__main__': main()
