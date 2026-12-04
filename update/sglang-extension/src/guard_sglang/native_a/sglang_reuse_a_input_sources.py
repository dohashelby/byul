"""Exact existing SGLang input source catalog, not installed-image authority."""
import json
from pathlib import Path
from guard.models import sha256_hex

CATALOG_SHA256 = 'f6ad215ec3a641212d0e3383ddf6f500218ba62676d639c852ac96094d49a3c6'


def release(version):
    if type(version) is not str or version not in {'0.5.22', '0.5.23'}:
        raise ValueError('SGLANG_INPUT_VERSION_UNSUPPORTED')
    raw = (Path(__file__).parent / 'assets' / 'sglang_reuse_a_input_sources.json').read_bytes()
    if sha256_hex(raw) != CATALOG_SHA256:
        raise ValueError('SGLANG_INPUT_SOURCE_CATALOG_CHANGED')
    data = json.loads(raw)
    if data.get('schema') != 'guard-sglang-input-path-source-candidates/1':
        raise ValueError('SGLANG_INPUT_CATALOG_INVALID')
    rows = [r for r in data['releases'] if r['version'] == version]
    if len(rows) != 1 or rows[0].get('source_status') != 'TAG_SOURCE_CANDIDATE':
        raise ValueError('SGLANG_INPUT_CATALOG_INVALID')
    return rows[0]
