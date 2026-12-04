import hashlib
import json

import pytest

from tools.sglang_campaign_progress import reconcile


def write(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record), encoding='utf-8')
    return path


def row(check, **fields):
    return {'side': 'baseline', 'version': '0.5.22', 'check_id': check, **fields}


def test_dispatch_and_policy_receipt_do_not_change_full_qualification(tmp_path):
    coverage = write(tmp_path / 'coverage.json', {
        'scope_count': 3, 'gpu_measured': 1,
        'rows': [row('SUP-01', state='PRIOR_GPU_MEASURED', remaining_evidence=[]),
                 row('SUP-05', state='GPU_EVIDENCE_OUTSTANDING', remaining_evidence=['worker binding']),
                 row('REQ-06', state='GPU_EVIDENCE_OUTSTANDING', remaining_evidence=['store trial'])],
    })
    r1 = write(tmp_path / 'r1' / 'verified-batch.json', {'baseline_supply': [
        row('SUP-05', status='COMPLETED', origin='DECLARED', gaps=['worker binding']),
    ]})
    r2 = write(tmp_path / 'r2' / 'verified-batch.json', {'rows': [
        row('SUP-05', status='FAILED_TO_DISPATCH', origin=None, reason='missing slot'),
    ]})
    receipt = write(tmp_path / 'r1' / 'owned.json', {'created_then_read': True})
    policies = write(tmp_path / 'policy.json', {'rows': [row(
        'REQ-06', status='owned read', remaining='issuer binding', partial_evidence_path='r1\\owned.json',
        partial_evidence_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
    )]})

    result = reconcile(coverage, [r1, r2], policies)
    assert result['fully_verified'] == 1
    assert result['remaining_full_verification'] == 2
    assert result['remaining_with_scoped_execution_or_policy_receipt'] == 2
    assert result['remaining_without_supplied_execution_or_policy_receipt'] == 0
    assert result['remaining_latest_execution_counts'] == {'COMPLETED': 1}
    assert result['rows'][1]['latest_execution']['round'] == 'r1'
    assert result['rows'][1]['latest_attempt']['status'] == 'FAILED_TO_DISPATCH'
    assert result['rows'][2]['testbed_policy']['evidence_path'] == 'r1/owned.json'

    receipt.write_text('{}', encoding='utf-8')
    with pytest.raises(ValueError, match='Operating evidence digest changed'):
        reconcile(coverage, [r1, r2], policies)
