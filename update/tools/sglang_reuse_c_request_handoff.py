"""Join saved normal response and protected native receipt originals; no live collection."""
import argparse
import inspect
import json
from pathlib import Path
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from tools.sglang_reuse_c_gateway_evidence import collect_existing_runtime_attempt
from tools.sglang_reuse_c_native_delivery import collect as collect_native


def collect(*, gateway_path, gateway_sha256, feed_path, feed_sha256,
            receipt_path, receipt_sha256, expected, producer_sha256, target_sha256,
            source_session, reader_gid, gateway_owner_uid, receipt_owner_uid,
            capture_path, capture_sha256, body_path, body_sha256,
            gateway_preparation_sha256, approved_roles, policy):
    """One shared original journal and approved scope for both existing collectors.

    Protected reads run first, unchanged. The normal collector rechecks the same
    pinned journal bytes when binding the pre-existing response capture/body.
    Correlation preserves approval findings and does not grant authenticity.
    """
    native = collect_native(gateway_path=gateway_path, gateway_sha256=gateway_sha256,
        feed_path=feed_path, feed_sha256=feed_sha256, receipt_path=receipt_path,
        receipt_sha256=receipt_sha256, expected=expected, producer_sha256=producer_sha256,
        target_sha256=target_sha256, source_session=source_session, reader_gid=reader_gid,
        gateway_owner_uid=gateway_owner_uid, receipt_owner_uid=receipt_owner_uid)
    source = {'environment': expected['environment'], 'target_id': expected['target_id'],
        'runtime_policy_sha256': expected['policy_sha256'], 'request_sha256': expected['request_sha256']}
    normal = collect_existing_runtime_attempt(journal_path=gateway_path, journal_sha256=gateway_sha256,
        capture_path=capture_path, capture_sha256=capture_sha256, body_path=body_path,
        body_sha256=body_sha256, source=source, run_id=expected['run_id'],
        session=expected['observation_session_id'], actor_sha256=expected['actor_sha256'],
        approved_roles=approved_roles, policy=policy, target_sha256=target_sha256,
        gateway_preparation_sha256=gateway_preparation_sha256)
    shared = ('journal_sha256', 'request_sha256', 'scope_sha256', 'started_line_sha256',
              'final_line_sha256', 'upstream_request_sha256', 'recorded_receipt_state')
    if (normal['attempt']['same_gateway_attempt_correlated'] is not True
            or native['attempt']['same_gateway_attempt_correlated'] is not True
            or any(normal['attempt'][key] != native['attempt'][key] for key in shared)):
        raise ValueError('C_REQUEST_HANDOFF_ATTEMPTS_DIFFER')
    chain = {key: native['attempt'][key] for key in shared}
    chain.update(target_sha256=target_sha256, gateway_preparation_sha256=gateway_preparation_sha256,
        response_capture_sha256=capture_sha256, response_body_sha256=body_sha256,
        native_feed_sha256=feed_sha256, receiver_journal_sha256=receipt_sha256,
        native_entry_sha256=native['delivery']['entry_sha256'],
        receiver_line_sha256=native['delivery']['receiver_line_sha256'])
    return {'schema': 'guard-sglang-saved-normal-request-handoff/1',
        'same_saved_request_correlated': True, 'chain': chain, 'chain_sha256': sha256_hex(canonical_json(chain)),
        'approval_inputs_sha256': sha256_hex(canonical_json({'approved_roles': approved_roles, 'policy': policy})),
        'normal_capture': normal, 'native_receipt': native,
        'independent_arrival_time_verified': False, 'producer_authenticated': False,
        'sender_authenticated': False, 'handler_execution_verified': False, 'whole_scope_complete': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path)
    parser.add_argument('--inputs-sha256', required=True)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args(argv)
    if not re.fullmatch('[0-9a-f]{64}', args.inputs_sha256):
        raise ValueError('C_REQUEST_HANDOFF_INPUT_PIN_REQUIRED')
    values = strict_json(dependency(args.inputs, args.inputs_sha256), limit=65536)
    if type(values) is not dict or set(values) != set(inspect.signature(collect).parameters):
        raise ValueError('C_REQUEST_HANDOFF_INPUT_FIELDS_INVALID')
    result = collect(**values)
    result['inputs_sha256'] = args.inputs_sha256
    encoded = canonical_json(result)
    with args.out.open('xb') as stream:
        stream.write(encoded)
    receipt = {'artifact_sha256': sha256_hex(encoded),
        'chain_sha256': result['chain_sha256'], 'same_saved_request_correlated': True,
        'handler_execution_verified': False, 'whole_scope_complete': False}
    print(json.dumps(receipt, sort_keys=True))
    return receipt


if __name__ == '__main__':
    main()
