"""Exact source layer for scheduler flow; no runtime or image qualification."""
import ast
import json
from pathlib import Path
from guard.models import sha256_hex
from .sglang_input_path_sources import source_profile_for_session as previous_profile

CATALOG_SHA256 = '7be297f5bfad1502d52781bfd3689d81a346eebbb2b5bb8df63b97cb8b03c14b'


def release(version):
    raw = (Path(__file__).with_name('assets') / 'sglang_scheduler_flow_sources.json').read_bytes()
    if sha256_hex(raw) != CATALOG_SHA256: raise ValueError('SGLANG_SCHEDULER_SOURCE_CATALOG_CHANGED')
    data = json.loads(raw)
    if data['schema'] != 'guard-sglang-scheduler-flow-source-candidates/1': raise ValueError('SGLANG_SCHEDULER_CATALOG_INVALID')
    row, = [r for r in data['releases'] if r['version'] == version]
    return row


def source_profile_for_session(version, prepared):
    profile = previous_profile(version, prepared)
    if type(prepared) is not dict or prepared.get('native_scheduler_flow_integrated') is not True: return profile
    row = release(version)
    if row['source_commit'] != profile['source_commit']: raise ValueError('SGLANG_SCHEDULER_SOURCE_BASE_CHANGED')
    for path, metadata in row['sources'].items():
        if path in profile['sources'] and profile['sources'][path] != metadata: raise ValueError('SGLANG_SCHEDULER_SOURCE_CONFLICT')
        profile['sources'][path] = metadata
    profile['groups']['scheduler_flow'] = sorted(row['sources'])
    reader = profile['inventory_script']
    node, = [n for n in ast.parse(reader).body if isinstance(n, ast.Assign)
        and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'FILES']
    files = sorted(set(ast.literal_eval(node.value)) | {p.removeprefix('sglang/') for p in row['sources']})
    reader = reader.replace(ast.get_source_segment(reader, node), 'FILES = ' + repr(tuple(files)), 1)
    profile['inventory_script'], profile['inventory_script_sha256'] = reader, sha256_hex(reader.encode())
    return profile
