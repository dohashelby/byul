"""Read original R29 artifacts into existing rule inputs; never create EVD/RES."""
import argparse
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

from guard.adapters.sglang_scheduler_flow_analysis import _join_copy_record_returns
from guard.executors.kubernetes_candidate_request_control import candidate_request_observations
from guard.judges.rule_table import RuleTableJudge
from guard.models import Observation, canonical_json, load_pack, sha256_hex
from guard.runtime.bounded import strict_json

IDS = ('LIF-10', 'LIF-12', 'REQ-05', 'REQ-08', 'REQ-12', 'SUP-08')


def read(path):
    with path.open('rb') as stream: raw = stream.read(16 * 1024**2 + 1)
    return strict_json(raw, limit=16 * 1024**2), {'path': str(path), 'sha256': sha256_hex(raw), 'bytes': len(raw)}


def original_observations(check_id, artifact):
    if check_id in {'LIF-10', 'LIF-12', 'REQ-12'}:
        return candidate_request_observations(artifact)
    if check_id in {'REQ-08', 'SUP-08'}:
        return artifact['analysis']['observations']
    return None  # A standalone model-selection projection has no original HTTP trial/policy receipt.


def preview(check, specifications):
    """Evaluate original values only; core admission/INV-11 inputs are unavailable."""
    observations = {k: Observation.model_validate(v) for k, v in specifications.items()}
    result = RuleTableJudge().judge(check, SimpleNamespace(observations=observations), check.judge.params, {})
    return {'rule_table_only': True, 'verdicts': {k:v.value for k,v in result.verdicts.items()},
        'reasons': result.reasons, 'missing_observations': result.missing_observations,
        'input_shapes': {k:{'collected':v.collected, 'value_type':type(v.value).__name__,
            **({'value':v.value} if v.value is None or type(v.value) is bool else {})} for k,v in observations.items()},
        'official_result_created': False, 'core_admission_and_INV11_replayed': False,
        'policy_values_reconstructed': False, 'evidence_origin_upgraded': False}


def replay(evidence_root, pack):
    rows = []
    for side, version in (('baseline','0.5.22'),('candidate','0.5.23')):
        for check_id in IDS:
            folder = evidence_root / side / 'restored-evidence' / check_id
            meta_path = folder / 'result.json'
            if not meta_path.is_file():
                row = {'version':version,'side':side,'check_id':check_id,
                    'original_target_check_result_present':False,'new_live_evidence':False,
                    'rule_input_preview':None,'missing':'No original per-check result; use an actual approved normal producer, not a substitute.'}
                supplement = evidence_root / (side + '-supplemental-normal-observations') / 'REQ-05-projection.json'
                if check_id == 'REQ-05' and supplement.is_file():
                    document, ref = read(supplement);projection = document['projection']
                    row['standalone_normal_projection'] = {'source':ref,
                        'current_process_count':len(projection['recordings']),
                        'all_current_process_contexts_verified':projection['all_current_process_contexts_verified'],
                        'original_gaps':projection['gaps'], 'original_data_origin':document['data_origin']}
                    row['missing'] = 'Standalone projection lacks the original normal HTTP trial/principal-policy/final worker model revision join; no rule values are invented.'
                rows.append(row)
                continue
            meta, meta_ref = read(meta_path)
            artifact_name = 'request-control.json' if check_id.startswith('LIF-') or check_id == 'REQ-12' else 'input-fields-candidate.json'
            path = folder / artifact_name
            if not path.is_file():
                rows.append({'version':version,'side':side,'check_id':check_id,'result':meta_ref,
                    'rule_input_preview':None,'missing':'Original value-bearing artifact absent; result.json collection booleans cannot substitute.'})
                continue
            artifact, reference = read(path)
            specs = original_observations(check_id, artifact)
            row = {'version':version,'side':side,'check_id':check_id,'result':meta_ref,'artifact':reference,
                'original_status':meta['status'],'original_origin':meta['origin'],
                'original_collection_flags':meta['observations'],
                'rule_input_preview':preview(pack.checks[check_id],specs) if specs is not None else None,
                'original_evidence_modified':False,'new_live_evidence':False}
            if check_id == 'LIF-10':
                records = artifact['native']['projection']['recordings'];trial_rows = []
                for trial in artifact['trials']:
                    selected = deepcopy(trial.get('scheduler_flow_candidates',[]))
                    _join_copy_record_returns(records, selected)
                    trial_rows.append({'case_id':trial['case_id'],
                        'matched_original_assignment_count':trial.get('observed_assignment_count_for_external_id'),
                        'new_copy_generation_candidates':sum(r.get('copy_record_generation_candidate') is not None for r in selected),
                        'copy_generation_gaps':sorted({r['copy_record_generation_gap'] for r in selected if r.get('copy_record_generation_gap')}),
                        'physical_completion_or_allocator_return_promoted':False})
                row['copy_generation_reanalysis'] = trial_rows
            rows.append(row)
    return {'schema':'byul-sglang-A-r32-original-rule-input-preview/1','rows':rows,
        'pack_ref':pack.ref().model_dump(mode='json'),'result_json_booleans_are_collection_flags':True,
        'official_EVD_or_RES_created':False,'whole_check_or_GPU_count_promoted':False,
        'missing_final_pipeline_inputs':['Original PLAN/POL/ENV/EVD objects and admission context',
            'Actual source/image-qualified full-scope device/allocator/recipient/model producers'],
        'engine_or_network_executed':False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-root',type=Path,required=True)
    parser.add_argument('--pack',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args();value = replay(args.evidence_root,load_pack(args.pack))
    with args.output.open('xb') as stream: stream.write(canonical_json(value))
    print('Read-only original rule inputs previewed; no EVD/RES or qualification created.')


if __name__ == '__main__': main()
