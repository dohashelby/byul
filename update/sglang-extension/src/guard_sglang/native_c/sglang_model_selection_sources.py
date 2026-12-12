"""Exact model selection/auth source candidates, without native admission."""
import ast
import json
from pathlib import Path

from guard.models import sha256_hex
from .sglang_usage_network_sources import source_profile_for_session as previous_profile

CATALOG_SHA256 = '89a8d22810d09476be22e4443714eedf89c14ee2ccc3ae7317dc561e74cc3e01'


def release(version):
    raw = (Path(__file__).with_name('assets') / 'sglang_model_selection_sources.json').read_bytes()
    if sha256_hex(raw) != CATALOG_SHA256: raise ValueError('SGLANG_MODEL_SOURCE_CATALOG_CHANGED')
    data = json.loads(raw)
    if data['schema'] != 'guard-sglang-model-selection-source-candidates/1': raise ValueError('SGLANG_MODEL_CATALOG_INVALID')
    row, = [r for r in data['releases'] if r['version'] == version]
    return row


def source_profile_for_session(version, prepared):
    profile = previous_profile(version, prepared)
    if type(prepared) is not dict or 'model_selection' not in prepared: return profile
    row = release(version)
    if row['source_commit'] != profile['source_commit']: raise ValueError('SGLANG_MODEL_SOURCE_BASE_CHANGED')
    for name, metadata in row['sources'].items():
        if name in profile['sources'] and profile['sources'][name] != metadata:
            raise ValueError('SGLANG_MODEL_SOURCE_CONFLICT')
        profile['sources'][name] = metadata
    profile['groups']['model_selection'] = sorted(row['sources'])
    reader = profile['inventory_script']
    node, = [n for n in ast.parse(reader).body if isinstance(n, ast.Assign)
             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'FILES']
    files = sorted(set(ast.literal_eval(node.value)) | {p.removeprefix('sglang/') for p in row['sources']})
    reader = reader.replace(ast.get_source_segment(reader, node), 'FILES = ' + repr(tuple(files)), 1)
    profile['inventory_script'], profile['inventory_script_sha256'] = reader, sha256_hex(reader.encode())
    return profile
