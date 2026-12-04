"""Bounded read-only fixed-source inventory for normal retry/output contracts."""
import argparse
import ast
from pathlib import Path
import subprocess

from guard.adapters.sglang_serving_sources import source_profile
from guard.adapters.sglang_scheduler_flow_sources import release
from guard.models import canonical_json, sha256_hex

PATHS = ('managers/scheduler.py', 'managers/schedule_batch.py', 'managers/tokenizer_manager.py',
    'managers/detokenizer_manager.py', 'managers/io_struct.py',
    'managers/scheduler_components/output_streamer.py', 'entrypoints/http_server.py',
    'entrypoints/openai/serving_base.py', 'entrypoints/openai/serving_completions.py',
    'entrypoints/openai/serving_chat.py', 'entrypoints/engine.py')
METHODS = {'_retry_storage_prefetch', '_add_request_to_queue', 'retract_decode', 'reset_for_retract',
    'generate_request', '_handle_batch_output', '_wait_one_response', 'stream_output',
    'handle_batch_token_id_out', '_build_completion_request', '_build_chat_request',
    'create_completion', 'create_chat_completion', '_convert_to_internal_request'}
TYPES = {'BaseReq', 'BaseBatchReq', 'GenerateReqInput', 'TokenizedGenerateReqInput',
    'BatchTokenIDOutput', 'BatchStrOutput'}


def inventory(raw):
    methods, types = [], []
    def visit(nodes, prefix=''):
        for node in nodes:
            if isinstance(node, ast.ClassDef):
                if node.name in TYPES:
                    fields = [n.target.id for n in node.body if isinstance(n, ast.AnnAssign)
                        and isinstance(n.target, ast.Name)]
                    types.append({'type': prefix + node.name, 'line': node.lineno, 'end_line': node.end_lineno,
                        'declared_field_names': fields,
                        'attempt_or_receiver_fields': [f for f in fields if any(t in f for t in (
                            'attempt', 'retry', 'family', 'recipient', 'delivery_receipt'))]})
                visit(node.body, prefix + node.name + '.')
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in METHODS:
                calls = sorted({ast.unparse(n.func) for n in ast.walk(node) if isinstance(n, ast.Call)
                    and any(t in ast.unparse(n.func) for t in ('retry', 'retract', 'send_pyobj', 'generate_request'))})
                methods.append({'point': prefix + node.name, 'line': node.lineno, 'end_line': node.end_lineno,
                    'ast_sha256': sha256_hex(ast.dump(node, include_attributes=False).encode()),
                    'yield_count': sum(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(node)),
                    'related_call_names': calls})
    visit(ast.parse(raw).body)
    return {'methods': methods, 'types': types}


def audit(git_dir):
    rows, retry_paths = [], {}
    for version in ('0.5.22', '0.5.23'):
        selected = release(version);known = source_profile(version)['sources'] | selected['sources']
        commit = selected['source_commit']
        search = subprocess.run(['git', '--git-dir', str(git_dir), 'grep', '-l', '-E',
            r'def .*retry|retry_attempt|retry_count|retract_decode|is_retracted|tenacity|retrying',
            commit, '--', 'python/sglang/srt'], capture_output=True, check=False)
        if search.returncode not in (0, 1): raise ValueError('LOCAL_SOURCE_SEARCH_UNAVAILABLE')
        retry_paths[version] = [line.split(':', 1)[1] for line in search.stdout.decode().splitlines()]
        for suffix in PATHS:
            path = 'sglang/srt/' + suffix
            proc = subprocess.run(['git', '--git-dir', str(git_dir), 'show', commit + ':python/' + path],
                capture_output=True, check=False)
            if proc.returncode: raise ValueError('LOCAL_SOURCE_UNAVAILABLE:' + version + ':' + path)
            digest = sha256_hex(proc.stdout);pin = known.get(path)
            if pin is not None and (pin['sha256'] != digest or pin['size'] != len(proc.stdout)):
                raise ValueError('LOCAL_SOURCE_PIN_MISMATCH:' + version + ':' + path)
            rows.append({'version': version, 'commit': commit, 'path': path, 'sha256': digest,
                'bytes': len(proc.stdout), 'existing_catalog_pinned': pin is not None, **inventory(proc.stdout)})
    return {'schema': 'byul-sglang-A-r31-normal-attempt-source-review/1', 'rows': rows,
        'bounded_retry_identifier_match_paths': retry_paths,
        'scope_note': 'Static identifiers include storage/disaggregation/other model paths. They do not establish activation, selected automatic-attempt production, receiver identity or a whole-package absence proof.',
        'selected_automatic_retry_producer': False, 'native_output_to_exact_message_producer': False,
        'actual_receiver_receipt_producer': False, 'network_used': False, 'engine_executed': False,
        'runtime_requalified': False, 'verdict_promoted': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--local-git-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args();result = audit(args.local_git_dir)
    with args.output.open('xb') as stream: stream.write(canonical_json(result))
    print('Reviewed 22 fixed version/path entries; no retry, receiver or runtime created.')


if __name__ == '__main__': main()
