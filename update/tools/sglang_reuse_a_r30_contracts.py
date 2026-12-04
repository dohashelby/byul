"""Local fixed Git source and preserved normal evidence only; never engine I/O."""
import argparse
import ast
from pathlib import Path
import subprocess

from guard.adapters.sglang_scheduler_flow_analysis import passive_resource_boundaries
from guard.adapters.sglang_scheduler_flow_sources import release
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

PATHS = ('managers/scheduler.py', 'managers/utils.py', 'managers/async_d2h_copy_worker.py',
    'managers/scheduler_components/batch_result_processor.py', 'mem_cache/allocator/base.py',
    'mem_cache/allocator/token.py', 'mem_cache/allocator/paged.py',
    'mem_cache/allocator/unified_sub_pool.py', 'mem_cache/allocator/unified_mamba.py',
    'mem_cache/allocator/unified_hybrid_swa.py', 'mem_cache/base_prefix_cache.py',
    'mem_cache/memory_pool.py', 'model_executor/model_runner.py')
METHODS = {'copy_to_cpu', '_copy_result_to_cpu', 'run_batch', 'process_batch_result_prefill',
    'process_batch_result_decode', 'query', 'set_done', 'free', 'free_group_end',
    '_release_page_ids', '_flush', 'set_latest_forward_done_event', 'set_inflight_forward',
    'free_kv_row', 'forward'}
CALLS = {'record', 'wait_stream', 'synchronize', 'query', 'free', 'free_page_ids',
    '_release_page_ids', 'set_latest_forward_done_event', 'set_inflight_forward', 'copy_to_cpu'}


def inventory(raw):
    methods = []
    def visit(nodes, prefix=''):
        for node in nodes:
            if isinstance(node, ast.ClassDef): visit(node.body, prefix + node.name + '.')
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in METHODS:
                calls = [{'line': n.lineno, 'callee': ast.unparse(n.func)} for n in ast.walk(node)
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in CALLS]
                methods.append({'point': prefix + node.name, 'line': node.lineno, 'end_line': node.end_lineno,
                    'ast_sha256': sha256_hex(ast.dump(node, include_attributes=False).encode()), 'calls': calls})
    visit(ast.parse(raw).body)
    return methods


def audit_sources(git_dir):
    rows = []
    for version in ('0.5.22', '0.5.23'):
        profile = release(version)
        for suffix in PATHS:
            path = 'sglang/srt/' + suffix
            proc = subprocess.run(['git', '--git-dir', str(git_dir), 'show',
                profile['source_commit'] + ':python/' + path], capture_output=True, check=False)
            row = {'version': version, 'commit': profile['source_commit'], 'path': path}
            if proc.returncode:
                if version != '0.5.22' or suffix != 'managers/async_d2h_copy_worker.py':
                    raise ValueError('LOCAL_FIXED_SOURCE_UNAVAILABLE:' + version + ':' + path)
                row['status'] = 'ABSENT_IN_FIXED_TAG'
            else:
                digest = sha256_hex(proc.stdout);metadata = profile['sources'].get(path)
                if metadata is not None and (metadata['sha256'] != digest or metadata['size'] != len(proc.stdout)):
                    raise ValueError('LOCAL_FIXED_SOURCE_PIN_MISMATCH:' + version + ':' + path)
                row.update(status='FIXED_SOURCE_REVIEW_ONLY', sha256=digest, bytes=len(proc.stdout),
                    existing_observer_catalog_pinned=metadata is not None, methods=inventory(proc.stdout))
            rows.append(row)
    return rows


def review_evidence(path):
    with path.open('rb') as stream: raw = stream.read(8 * 1024**2 + 1)
    document = strict_json(raw, limit=8 * 1024**2)
    if document.get('profile') != 'kubernetes-candidate-request-control/1' or document.get('slot') != 'lif10':
        raise ValueError('NORMAL_LIF10_EVIDENCE_REQUIRED')
    return {'path': str(path), 'sha256': sha256_hex(raw), 'bytes': len(raw),
        'original_missing': document['missing'], 'original_data_origin': document['native']['data_origin'],
        'trials': {trial['case_id']: passive_resource_boundaries(trial.get('scheduler_flow_candidates', []))
            for trial in document['trials']}, 'original_verdict_changed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--local-git-dir', type=Path, required=True)
    parser.add_argument('--baseline-evidence', type=Path, required=True)
    parser.add_argument('--candidate-evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists(): raise ValueError('NEW_OUTPUT_REQUIRED')
    result = {'schema': 'byul-sglang-A-r30-source-resource-review/1',
        'sources': audit_sources(args.local_git_dir),
        'evidence': {'0.5.22': review_evidence(args.baseline_evidence),
                     '0.5.23': review_evidence(args.candidate_evidence)},
        'engine_imported': False, 'network_used': False, 'added_synchronization': False,
        'new_gpu_execution': False, 'runtime_image_requalified': False, 'verdict_promoted': False}
    with args.output.open('xb') as stream: stream.write(canonical_json(result))
    print('Fixed local source and preserved normal resource boundaries reviewed; no runtime promotion.')


if __name__ == '__main__': main()
