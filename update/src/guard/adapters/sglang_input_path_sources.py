"""Fixed input conversion/validation sources; no installed-image admission."""
import ast
import json
from pathlib import Path
from guard.models import sha256_hex
from .sglang_model_selection_sources import source_profile_for_session as previous_profile

CATALOG_SHA256 = 'f6ad215ec3a641212d0e3383ddf6f500218ba62676d639c852ac96094d49a3c6'


def release(version):
    raw = (Path(__file__).with_name('assets') / 'sglang_input_path_sources.json').read_bytes()
    if sha256_hex(raw) != CATALOG_SHA256: raise ValueError('SGLANG_INPUT_SOURCE_CATALOG_CHANGED')
    data = json.loads(raw)
    if data['schema'] != 'guard-sglang-input-path-source-candidates/1': raise ValueError('SGLANG_INPUT_CATALOG_INVALID')
    row, = [r for r in data['releases'] if r['version'] == version]
    return row


def source_profile_for_session(version, prepared):
    profile = previous_profile(version, prepared)
    if type(prepared) is not dict or 'input_path' not in prepared: return profile
    row = release(version)
    if row['source_commit'] != profile['source_commit']: raise ValueError('SGLANG_INPUT_SOURCE_BASE_CHANGED')
    for path, metadata in row['sources'].items():
        if path in profile['sources'] and profile['sources'][path] != metadata: raise ValueError('SGLANG_INPUT_SOURCE_CONFLICT')
        profile['sources'][path] = metadata
    profile['groups']['input_path'] = sorted(row['sources'])
    reader = profile['inventory_script']
    node, = [n for n in ast.parse(reader).body if isinstance(n, ast.Assign)
        and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'FILES']
    files = sorted(set(ast.literal_eval(node.value)) | {p.removeprefix('sglang/') for p in row['sources']})
    reader = reader.replace(ast.get_source_segment(reader, node), 'FILES = ' + repr(tuple(files)), 1)
    profile['inventory_script'], profile['inventory_script_sha256'] = reader, sha256_hex(reader.encode())
    return profile
