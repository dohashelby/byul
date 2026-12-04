"""Reconcile scoped trial progress without changing final campaign grades."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


EXECUTED = frozenset({'COMPLETED', 'ABORTED'})
TRIAL_STATUSES = EXECUTED | {'FAILED_TO_DISPATCH', 'NOT_EXECUTED'}


def _read(path):
    raw = path.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def _identity(row):
    check = row.get('check_id', row.get('check'))
    if not isinstance(check, str) or not all(isinstance(row.get(k), str) for k in ('side', 'version')):
        raise ValueError('Incomplete campaign row identity')
    return row['side'], row['version'], check


def _policy_receipt(campaign_root, row):
    relative = row.get('partial_evidence_path')
    digest = row.get('partial_evidence_sha256')
    if relative is None and digest is None:
        return None
    if not isinstance(relative, str) or not isinstance(digest, str):
        raise ValueError('Operating evidence requires a path and digest')
    path = (campaign_root / relative.replace('\\', '/')).resolve()
    if not path.is_relative_to(campaign_root):
        raise ValueError('Operating evidence path is outside the campaign')
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f'Operating evidence digest changed for {relative}')
    return path.relative_to(campaign_root).as_posix()


def reconcile(coverage_path, round_reports, policy_path=None):
    """Build a new view from preserved coverage and chronological round reports."""
    coverage, coverage_sha = _read(coverage_path)
    campaign_root = coverage_path.resolve().parent
    rows = {}
    for source in coverage['rows']:
        key = _identity(source)
        if key in rows:
            raise ValueError(f'Duplicate campaign row {key}')
        rows[key] = {'side': key[0], 'version': key[1], 'check_id': key[2],
                     'qualification_state': source['state'], 'baseline_gaps': source['remaining_evidence']}
    qualified = sum(row['qualification_state'] == 'PRIOR_GPU_MEASURED' for row in rows.values())
    if len(rows) != coverage['scope_count'] or qualified != coverage['gpu_measured']:
        raise ValueError('Campaign coverage totals do not match its rows')

    report_digests = {}
    for path in round_reports:
        name = path.parent.name
        if name in report_digests:
            raise ValueError(f'Duplicate round report {name}')
        report, report_digests[name] = _read(path)
        seen_rows = set()
        for trial in report.get('rows', report.get('baseline_supply', [])):
            key = _identity(trial)
            status = trial.get('status', trial.get('execution_status'))
            if key not in rows or key in seen_rows or status not in TRIAL_STATUSES:
                raise ValueError(f'Invalid round row {name} {key} {status}')
            seen_rows.add(key)
            result = {'round': name, 'status': status, 'origin': trial.get('origin'),
                      'reason': trial.get('abort_reason') or trial.get('reason'),
                      'gaps': trial.get('gaps')}
            rows[key]['latest_attempt'] = result
            if status in EXECUTED:
                rows[key]['latest_execution'] = result
        if not seen_rows:
            raise ValueError(f'Round report has no scoped rows: {name}')

    policy_sha = None
    if policy_path is not None:
        policy, policy_sha = _read(policy_path)
        for source in policy['rows']:
            key = _identity(source)
            if key not in rows or 'testbed_policy' in rows[key]:
                raise ValueError(f'Invalid testbed policy row {key}')
            rows[key]['testbed_policy'] = {
                'status': source['status'], 'remaining': source['remaining'],
                'evidence_path': _policy_receipt(campaign_root, source),
                'evidence_sha256': source.get('partial_evidence_sha256'),
            }

    remaining = [row for row in rows.values() if row['qualification_state'] != 'PRIOR_GPU_MEASURED']
    runtime_counts = Counter(row['latest_execution']['status'] for row in remaining if 'latest_execution' in row)
    policy_verified = sum(bool(row.get('testbed_policy', {}).get('evidence_path')) for row in remaining)
    observed = sum('latest_execution' in row or bool(row.get('testbed_policy', {}).get('evidence_path'))
                   for row in remaining)
    return {
        'schema': 'byul-sglang-scoped-progress/1', 'coverage_sha256': coverage_sha,
        'round_report_sha256': report_digests, 'testbed_policy_report_sha256': policy_sha,
        'scope_count': len(rows), 'fully_verified': qualified, 'remaining_full_verification': len(remaining),
        'remaining_latest_execution_counts': dict(runtime_counts),
        'remaining_with_testbed_policy_receipt': policy_verified,
        'remaining_with_scoped_execution_or_policy_receipt': observed,
        'remaining_without_supplied_execution_or_policy_receipt': len(remaining) - observed,
        'rows': list(rows.values()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--coverage', type=Path, required=True)
    parser.add_argument('--round-report', type=Path, action='append', default=[], help='List earliest first.')
    parser.add_argument('--testbed-policy-report', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    result = reconcile(args.coverage, args.round_report, args.testbed_policy_report)
    with args.out.open('x', encoding='utf-8') as target:
        json.dump(result, target, ensure_ascii=False, indent=2)
        target.write('\n')


if __name__ == '__main__':
    main()
