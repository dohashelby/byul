"""Additional telemetry sources; neither feature absence nor installed-image proof."""
import ast
import json
from pathlib import Path

from guard.models import sha256_hex
from .sglang_serving_sources import source_profile as serving_profile

ROOT = Path(__file__).with_name('assets')
CATALOG_SHA256 = 'ca5d46adf431daa3caaf7c1056c937aba908b50a314b919b8ddbd699a92e3bd4'
GROUP = ('sglang/srt/observability/trace.py', 'sglang/srt/observability/trace_async.py',
    'sglang/srt/entrypoints/openai/usage_processor.py', 'sglang/srt/environ.py',
    'sglang/srt/entrypoints/http_server.py', 'sglang/srt/server_args.py',
    'sglang/srt/runtime_context.py', 'sglang/srt/utils/common.py')
PACKAGES = ('fastapi', 'opentelemetry-api', 'opentelemetry-sdk',
    'opentelemetry-exporter-otlp-proto-http', 'opentelemetry-exporter-otlp-proto-grpc')


def source_profile(version):
    raw = (ROOT / 'sglang_usage_network_sources.json').read_bytes()
    if sha256_hex(raw) != CATALOG_SHA256:
        raise ValueError('SGLANG_USAGE_SOURCE_CATALOG_CHANGED')
    data = json.loads(raw)
    if data['schema'] != 'guard-sglang-usage-network-source-candidates/1':
        raise ValueError('SGLANG_USAGE_SOURCE_CATALOG_INVALID')
    release, = [r for r in data['releases'] if r['version'] == version]
    profile = serving_profile(version)
    if (release['source_commit'] != profile['source_commit']
            or data['reader_base_sha256'] != profile['inventory_script_sha256']):
        raise ValueError('SGLANG_USAGE_SOURCE_BASE_CHANGED')
    for path, row in release['sources'].items():
        if path in profile['sources'] and profile['sources'][path] != row:
            raise ValueError('SGLANG_USAGE_SOURCE_CONFLICT')
        profile['sources'][path] = row
    profile['groups']['usage_network'] = list(GROUP)
    reader = profile['inventory_script']
    for name in ('FILES', 'PACKAGES'):
        node, = [n for n in ast.parse(reader).body if isinstance(n, ast.Assign)
                 and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
        if name == 'FILES':
            values = sorted(set(ast.literal_eval(node.value)) | {p.removeprefix('sglang/') for p in release['sources']})
            replacement = 'FILES = ' + repr(tuple(values))
        else:
            values = sorted(set(ast.literal_eval(node.value.args[0])) | set(PACKAGES))
            replacement = 'PACKAGES = frozenset(' + repr(tuple(values)) + ')'
        reader = reader.replace(ast.get_source_segment(reader, node), replacement, 1)
    profile['inventory_script'], profile['inventory_script_sha256'] = reader, sha256_hex(reader.encode())
    return profile


def source_profile_for_session(version, prepared):
    return source_profile(version) if type(prepared) is dict and 'usage_network' in prepared else serving_profile(version)
