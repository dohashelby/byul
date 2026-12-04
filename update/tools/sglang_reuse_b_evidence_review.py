"""Read retained R8/R9 artifacts; never run or reclassify an engine trial."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import zipfile

from guard.adapters.sglang_initialization_analysis import sglang_reuse_b_stage_inventory

CHECKS = ('LIF-01', 'LIF-07', 'LIF-14', 'REQ-20', 'SUP-05', 'SUP-07',
          'SUP-09', 'SUP-11', 'SUP-12', 'SUP-13')
ARCHIVES = {
    'R8': 'sglang-env-s-aws-r8-candidate-20261202/candidate-supply-evidence.zip',
    'R9': 'sglang-env-s-aws-r9-startup-20261202/candidate-startup-evidence.zip',
}


def sglang_reuse_b_review_archive(path):
    original = path.read_bytes()
    report = {'archive': str(path), 'archive_sha256': hashlib.sha256(original).hexdigest(),
              'artifacts': []}
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError('REUSE_B_DUPLICATE_ARCHIVE_MEMBER')
        manifest = json.loads(archive.read('manifest.json'))
        if set(manifest) != set(names) - {'manifest.json'}:
            raise ValueError('REUSE_B_ARCHIVE_MANIFEST_SCOPE_MISMATCH')
        for name, expected in manifest.items():
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise ValueError('REUSE_B_ARCHIVE_MEMBER_CHANGED')
        report['manifest_file_bytes_verified'] = len(manifest)
        for name in names:
            if not name.endswith(('candidate_supply_load.json', 'candidate_supply_metadata.json', 'startup-candidate.json')):
                continue
            value = json.loads(archive.read(name))
            row = {'path': name, 'sha256': manifest[name]}
            if 'capture' in value and value['capture']:
                projection = value['capture']['projection']
                records = projection['recordings']
                row.update(original_missing=value['missing'], original_gaps=projection['gaps'])
                if name.startswith('LIF-01/'):
                    row['observed_startup_stages'] = sglang_reuse_b_stage_inventory(records)
                else:
                    row['processes'] = [{
                        'context': r['summary']['context'], 'recording_sha256': r['sha256'],
                        'completed_source_bound_calls': sum(c['source_pair_verified'] and c['phase'] == 'RETURN'
                            for c in r['summary']['calls']),
                        'source_modules_observed': r['summary'].get('source_modules_observed'),
                        'source_binding_metadata_retained': 'source_modules_observed' in r['summary'],
                        'original_gaps': r['summary']['gaps'],
                    } for r in records]
            if 'campaign' in value:
                campaign = value['campaign']
                row.update(original_facts=value['analysis']['facts'], original_gaps=value['analysis']['gaps'],
                    delay_capture_present=bool(campaign['captures'].get('delay')))
                row['control_timing'] = []
                for control in campaign['controls']:
                    p = control['projection']; hold = p.get('hold')
                    if hold:
                        row['control_timing'].append({'action': p['action'],
                            'configured_hold_ms': hold['max_hold_ms'],
                            'elapsed_at_control_start_ms': (p['started_ns'] - hold['entered_ns']) / 1000000,
                            'elapsed_at_control_end_ms': (p['finished_ns'] - hold['entered_ns']) / 1000000})
            report['artifacts'].append(row)
    if hashlib.sha256(path.read_bytes()).hexdigest() != report['archive_sha256']:
        raise ValueError('REUSE_B_ARCHIVE_CHANGED_DURING_READ')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-root', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    root, out = args.evidence_root.resolve(), args.out.resolve()
    if not out.is_relative_to(root/'sglang-reuse-b-20261202'):
        raise ValueError('REUSE_B_OUTPUT_OUTSIDE_OWNED_ROOT')
    report = {'schema': 'sglang-reuse-b-retained-evidence-review/1',
        'reviewed_at': datetime.now(timezone.utc).isoformat(),
        'scope': {'checks': list(CHECKS), 'campaign_checks': 44, 'environment': 'S',
                  'versions': ['0.5.22', '0.5.23'], 'obs09': 'original_goal_unverified'},
        'is_new_gpu_measurement': False, 'security_results_changed': False,
        'archives': {key: sglang_reuse_b_review_archive(root/name) for key, name in ARCHIVES.items()},
        'input_rows': {}}
    for name in ('sglang-env-s-open-evidence-20261202.csv', 'sglang-env-s-open-inputs-20261202.csv'):
        raw = (root/name).read_bytes()
        report['input_rows'][name] = {'sha256': hashlib.sha256(raw).hexdigest(),
            'rows': [row for row in csv.DictReader(raw.decode('utf-8-sig').splitlines()) if row['점검'] in CHECKS]}
    out.mkdir(parents=True, exist_ok=False)
    (out/'retained-evidence-review.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    print(str(out/'retained-evidence-review.json'))


if __name__ == '__main__':
    main()
