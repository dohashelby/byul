"""Re-read closed R42 originals through the product metadata receiver only."""
import argparse
import hashlib
import json
from pathlib import Path

from guard.adapters.sglang_model_selection_control import sglang_reuse_a_analyze_model_supply_artifacts

SOURCE_MANIFEST = '4c56ced11b1545ee253e4fda488b3756ce3a9a405733c1bb6952ea489b9b66d6'
SUPPLY_SENSOR = '05ba3664770e8f8d82cffa02a45331297d7191f9e4fa85e072ba04c9e86bd6ef'


def reference(path, limit=128 * 1024**2):
    path = Path(path)
    digest, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        while chunk := stream.read(1024**2):
            size += len(chunk)
            if size > limit: raise ValueError('R42_A_REVIEW_FILE_BOUND')
            digest.update(chunk)
    return {'path':str(path),'sha256':digest.hexdigest(),'bytes':size}


def read(path):
    ref = reference(path, 32 * 1024**2)
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != ref['sha256']:
        raise ValueError('R42_A_REVIEW_SOURCE_CHANGED')
    return json.loads(raw), ref


def review(assignment_path, matrix_path, round_root):
    assigned, a_ref = read(assignment_path)
    matrix, matrix_ref = read(matrix_path)
    summary, summary_ref = read(round_root/'summary.json')
    stop, stop_ref = read(round_root/'aws-stop-independent.json')
    if (assigned['cycle_id'] != 'R42' or assigned['role'] != 'A'
            or matrix['cycle_id'] != 'R42' or len(matrix['rows']) != 88
            or summary['round'] != 'R42-abc' or summary['both_instances_stopped'] is not True
            or len(stop['instances']) != 2 or any(x['state'] != 'stopped' for x in stop['instances'])
            or assigned['matrix']['sha256'] != matrix_ref['sha256']
            or assigned['source_manifest_sha256'] != summary['source_manifest_sha256']
            or assigned['source_manifest_sha256'] != SOURCE_MANIFEST):
        raise ValueError('R42_A_CLOSED_MATCHED_INPUTS_REQUIRED')
    originals, archives, rows, input_rows = [], [], [], []
    for assigned_row in assigned['rows']:
        if not assigned_row.get('r42'): continue
        for pinned in assigned_row['r42']['raw_evidence'].values():
            _, actual = read(pinned['path'])
            if actual['sha256'] != pinned['sha256']: raise ValueError('R42_A_ASSIGNED_ORIGINAL_HASH_MISMATCH')
            originals.append(actual)
    for side,version in [('baseline','0.5.22'),('candidate','0.5.23')]:
        archive = reference(round_root/side/'evidence.zip')
        if archive['sha256'] != summary['sides'][side]['archive_sha256']:
            raise ValueError('R42_A_ARCHIVE_HASH_MISMATCH')
        archives.append(archive)
        a, = [r for r in assigned['rows'] if r['check_id']=='REQ-05' and r['side']==side and r['version']==version]
        b, = [r for r in matrix['rows'] if r['check_id']=='SUP-05' and r['side']==side and r['version']==version]
        a_ref_raw = a['r42']['raw_evidence']['model-selection-candidate.json']
        b_ref_raw = b['r42']['raw_evidence']['supply_input_snapshot.json']
        model, model_ref = read(a_ref_raw['path'])
        _, supply_ref = read(b_ref_raw['path'])
        if model_ref['sha256'] != a_ref_raw['sha256'] or supply_ref['sha256'] != b_ref_raw['sha256']:
            raise ValueError('R42_A_ORIGINAL_HASH_MISMATCH')
        originals += [model_ref,supply_ref]
        artifact_sha = {x['producer_asset_sha256'] for t in model['analysis']['trials']
            for c in t['request_bound_configured_worker_candidates'] for x in c['existing_supply_model_reference_candidates']}
        if artifact_sha != {SUPPLY_SENSOR}: raise ValueError('R42_A_EXISTING_SOURCE_PIN_MISMATCH')
        original_trials = model['analysis']['trials']
        official, = [r for r in summary['sides'][side]['rows'] if r['check_id']=='REQ-05']
        if official['normalized_observations']['model_use_trials']['value'] != original_trials:
            raise ValueError('R42_A_ORIGINAL_RULE_INPUT_MISMATCH')
        derived = sglang_reuse_a_analyze_model_supply_artifacts(Path(model_ref['path']).read_bytes(),
            Path(supply_ref['path']).read_bytes(),version=version,model_sha256=model_ref['sha256'],
            supply_sha256=supply_ref['sha256'],supply_sensor_sha256=SUPPLY_SENSOR,
            source_manifest_sha256=assigned['source_manifest_sha256'],cycle_id='R42')
        rows.append({'version':version,'side':side,'check_id':'REQ-05','model_original':model_ref,
            'supply_original':supply_ref,'original_model_rule_input_identical':True,
            'product_derived_analysis':derived,'original_verdict_rejudged':False,
            'classification':'DECLARED source-bound metadata only; loader body, artifact/weight revision, native device and policy authority unverified'})
    for check in ('REQ-08','SUP-08'):
        for side,version in [('baseline','0.5.22'),('candidate','0.5.23')]:
            r, = [r for r in assigned['rows'] if r['check_id']==check and r['side']==side and r['version']==version]
            pinned = r['r42']['raw_evidence']['input-fields-candidate.json']
            original, _ = read(pinned['path'])
            official, = [r for r in summary['sides'][side]['rows'] if r['check_id']==check]
            key = 'reused_input_trials' if check == 'REQ-08' else 'code_selection_trials'
            received = official['normalized_observations'][key]['value']
            if check == 'REQ-08': received = [t for group in received for t in group['trials']]
            trials = original['analysis']['trials']
            if len(trials)!=4 or len(received)!=4 or any(sum(t==x for t in received)!=1 for x in trials):
                raise ValueError('R42_A_INPUT_ORIGINAL_RULE_INPUT_MISMATCH')
            input_rows.append({'check_id':check,'side':side,'version':version,'original':pinned,
                'original_to_rule_input_identical':True,'normal_slots':len(trials),
                'actual_worker_consumption_verified':original['analysis']['actual_worker_consumption_verified'],
                'final_code_identity_verified':original['analysis']['final_code_identity_verified'],
                'new_same_normal_GPU_candidate':False})
    originals = list({x['path']:x for x in originals}.values())
    return {'schema':'byul-R42-A-product-model-supply-review/1','cycle_id':'R42','assignment':a_ref,
        'matrix':matrix_ref,'summary':summary_ref,'independent_stop':stop_ref,
        'source_manifest_sha256':assigned['source_manifest_sha256'],'verified_originals':originals,
        'verified_archives':archives,'rows':rows,'unchanged_input_rows':input_rows,
        'originals_or_EVD_RES_or_policy_modified':False,
        'new_GPU_or_Runtime_run':False,'new_full_scope_qualification':False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assignment',type=Path,required=True)
    parser.add_argument('--matrix',type=Path,required=True)
    parser.add_argument('--round-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    result = review(args.assignment,args.matrix,args.round_root)
    with args.output.open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(result,stream,ensure_ascii=False,indent=2)
        stream.write('\n')
    print('Both closed R42 pairs reached product model_use_trials as metadata; no body or qualification promotion.')


if __name__ == '__main__': main()
