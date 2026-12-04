"""Re-read R38 FORBID probe evidence; never reconstruct missing runtime receipts."""
import argparse
from copy import deepcopy
from pathlib import Path

from guard.adapters.sglang_request_identity_control import forbid_nonuse_observation
from guard.executors.kubernetes_candidate_request_control import candidate_request_observations
from guard.models import Ref, canonical_json, sha256_hex
from tools.sglang_reuse_a_r32_replay import read


def review(root, policy_projection, probe_source):
    policy = policy_projection['policy_values']
    if (policy_projection.get('schema') != 'byul-A-R38-LIF12-policy-subset/1'
            or policy_projection.get('subset_sha256') != sha256_hex(canonical_json(policy))
            or Ref.model_validate(policy_projection['policy_ref']).kind != 'POL'
            or policy_projection.get('new_Policy_or_verdict_created') is not False):
        raise ValueError('POLICY_SUBSET_REFERENCE_INVALID')
    rows = []
    for side, version in [('baseline', '0.5.22'), ('candidate', '0.5.23')]:
        folder = root / side / 'restored-evidence/LIF-12'
        artifact, source_ref = read(folder / 'request-control.json')
        original_result, result_ref = read(folder / 'result.json')
        before = deepcopy(candidate_request_observations(artifact))
        observed = forbid_nonuse_observation(artifact['trials'], artifact['native'], artifact['transport'],
            probe_source, policy, artifact['normal_collection_attribution'])
        assert before == candidate_request_observations(artifact)
        rows.append({'check_id': 'LIF-12', 'side': side, 'version': version,
            'original_artifact': source_ref, 'original_result': result_ref,
            'original_status': original_result['status'], 'original_origin': original_result['origin'],
            'current_policy_context_ref': policy_projection['policy_ref'],
            'original_direct_artifact_full_policy_ref_present': False,
            'forbid_nonuse_diagnostic': observed,
            'original_rule_input_values_unchanged': True,
            'new_native_layer_configuration_receipt_collected': False,
            'new_EVD_RES_or_qualification_created': False})
    return {'schema': 'byul-A-R38-forbid-nonuse-original-review/1', 'rows': rows,
        'source': 'Preserved R38 artifact values + exact recorded probe program + main-provided executed policy subset',
        'whole_path_retry_nonoccurrence_promoted': False, 'engine_or_network_executed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-root', type=Path, required=True)
    parser.add_argument('--policy-subset', type=Path, required=True)
    parser.add_argument('--probe-source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    policy, _ = read(args.policy_subset)
    with args.probe_source.open('rb') as stream:
        raw = stream.read(128 * 1024 + 1)
    if len(raw) > 128 * 1024:
        raise ValueError('PROBE_PROGRAM_TOO_LARGE')
    result = review(args.evidence_root, policy, raw.decode('utf-8'))
    with args.output.open('xb') as stream:
        stream.write(canonical_json(result))
    print('Two R38 FORBID selected-probe diagnostics re-read; full-layer nonuse remains unverified.')


if __name__ == '__main__':
    main()
