"""Read preserved R37 projections; produce diagnostics, never a new EVD/RES."""
import argparse
from copy import deepcopy
from pathlib import Path

from guard.adapters.sglang_scheduler_flow_analysis import normal_collection_attribution
from guard.executors.kubernetes_candidate_request_control import (
    SCOPE_GAPS, candidate_native_collection_gaps, candidate_request_observations,
)
from guard.models import canonical_json
from tools.sglang_reuse_a_r32_replay import read


def review_request(artifact):
    """Use original value-bearing trials and references, without fresh admission."""
    original = deepcopy(candidate_request_observations(artifact))
    trials = artifact['trials']
    analysis = {
        'trial_invocations': {t['case_id']: t.get('attempt_invocation_hmac_sha256') for t in trials},
        'request_lifetime_evidence': {t['case_id']: t.get('request_lifetime_evidence') for t in trials},
        'trials': {t['case_id']: t.get('scheduler_flow_candidates', []) for t in trials},
    }
    attribution = normal_collection_attribution(artifact['native'], trials, analysis)
    native_blockers, legacy = candidate_native_collection_gaps(
        artifact['native']['projection']['gaps'], attribution,
        normal_only=artifact.get('normal_attempt_observation_only') is True)
    other = sorted(set(artifact['missing']) - SCOPE_GAPS[artifact['check_id']]
                   - {'native_producer_unregistered'} - set(legacy))
    assert original == candidate_request_observations(artifact)
    return {'attribution': attribution, 'native_collection_blockers': native_blockers,
        'other_original_collection_blockers': other, 'legacy_native_gap_union': legacy,
        'original_rule_input_values_unchanged': True, 'original_EVD_RES_or_status_changed': False,
        'projection_reanalysis_only': True, 'fresh_prepared_source_image_or_producer_admission': False,
        'automatic_retry_or_recipient_or_device_qualified': False}


def replay(root):
    rows = []
    for side, version in [('baseline', '0.5.22'), ('candidate', '0.5.23')]:
        for check in ['LIF-12', 'REQ-12']:
            folder = root / side / 'restored-evidence' / check
            artifact, source = read(folder / 'request-control.json')
            result, result_source = read(folder / 'result.json')
            rows.append({'side': side, 'version': version, 'check_id': check,
                'artifact': source, 'result_source': result_source,
                'original_status': result['status'], 'original_origin': result['origin'],
                **review_request(artifact)})
    return {'schema': 'byul-sglang-A-r38-preserved-R37-replay/1', 'rows': rows,
        'originals_modified': False, 'engine_or_external_execution': False,
        'official_result_created': False, 'GPU_qualification_promoted': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.evidence_root)
    with args.output.open('xb') as stream:
        stream.write(canonical_json(result))
    print('Four preserved R37 normal projections reviewed; no original or official result changed.')


if __name__ == '__main__':
    main()
