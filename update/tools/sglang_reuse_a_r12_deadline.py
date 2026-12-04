"""Read preserved R12 summaries; emit a new bounded offline interpretation."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from guard.adapters.sglang_scheduler_flow_analysis import _disconnect_boundary_timing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-root', type=Path, required=True)
    parser.add_argument('--max-delay-ms', type=int, required=True)
    parser.add_argument('--delay-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = {'schema':'guard-sglang-reuse-a-offline-deadline/1', 'gpu_execution':False,
        'new_runtime_observation':False, 'delay_input_source':args.delay_source, 'sides':{}}
    for side in ('baseline', 'candidate'):
        path = args.evidence_root/side/'restored-evidence/LIF-10/request-control.json'
        raw = path.read_bytes(); summary = json.loads(raw)
        trial, = [r for r in summary['trials'] if r['case_id']=='disconnect']
        selected = deepcopy(trial); selected['termination_max_delay_ms'] = args.max_delay_ms
        result['sides'][side] = {'source_file':str(path.absolute()), 'source_file_sha256':hashlib.sha256(raw).hexdigest(),
            'interpretation':_disconnect_boundary_timing(summary['native']['projection']['recordings'], selected,
                trial['scheduler_flow_candidates'], trial['scheduler_disconnect_candidates'])}
        if path.read_bytes() != raw:
            raise ValueError('OFFLINE_SOURCE_CHANGED')
    with args.output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


if __name__ == '__main__':
    main()
