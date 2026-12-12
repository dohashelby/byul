"""Inspect an already loaded response handler using B's exact body/file reader.

This is a caller-invoked, read-only boundary: it imports no engine and invokes
no handler. A selected function's correspondence is not execution/authority.
"""
import sys
import types
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from .sglang_audit_auth_preparation import release

MODULE='sglang.srt.entrypoints.http_server'
POINTS={'/v1/completions':'openai_v1_completions','/v1/chat/completions':'openai_v1_chat_completions'}


def inspect_loaded_response_handler(version,endpoint,*,code_digest,context_reader,file_reader,module_table=None):
    from ..native_b import source_provenance as provenance
    if endpoint not in POINTS:raise ValueError('C_RESPONSE_LOADED_ENDPOINT_UNSUPPORTED')
    pin=release(version)['sources']['sglang/srt/entrypoints/http_server.py']
    table=sys.modules if module_table is None else module_table
    if type(table) is not dict:raise ValueError('C_RESPONSE_LOADED_MODULE_TABLE_INVALID')
    module=table.get(MODULE);body=vars(module).get(POINTS[endpoint]) if type(module) is types.ModuleType else None
    snapshot=provenance.inspect_selected_source_body(body,module_name=MODULE,qualname=POINTS[endpoint],
        expected_source_sha256=pin['sha256'],code_digest=code_digest,context_reader=context_reader,
        file_reader=file_reader,module_table=module_table)
    return {'schema':'guard-sglang-loaded-response-handler/1','version':version,'endpoint':endpoint,
        'selected_body_file_snapshot':snapshot,'source_expected_bytes':pin['size'],
        'same_request_attribution_verified':False,'actual_handler_execution_verified':False,
        'option_parsing_or_application_verified':False,'actual_actor_authority_verified':False,'whole_check_verified':False}


def review_loaded_response_pair(before,after,*,version,endpoint,context,latest_ns):
    """Validate original B snapshots; no request/role claim is admitted here."""
    from ..native_b import source_provenance as provenance
    if endpoint not in POINTS:raise ValueError('C_RESPONSE_LOADED_ENDPOINT_UNSUPPORTED')
    pin=release(version)['sources']['sglang/srt/entrypoints/http_server.py'];snapshots=[]
    for row in (before,after):
        if (type(row) is not dict or set(row)!={'schema','version','endpoint','selected_body_file_snapshot','source_expected_bytes',
                'same_request_attribution_verified','actual_handler_execution_verified','option_parsing_or_application_verified',
                'actual_actor_authority_verified','whole_check_verified'} or row['schema']!='guard-sglang-loaded-response-handler/1'
                or row['version']!=version or row['endpoint']!=endpoint or row['source_expected_bytes']!=pin['size']
                or any(row[k] is not False for k in ('same_request_attribution_verified','actual_handler_execution_verified',
                    'option_parsing_or_application_verified','actual_actor_authority_verified','whole_check_verified'))):
            raise ValueError('C_RESPONSE_LOADED_SNAPSHOT_CHANGED')
        value=row['selected_body_file_snapshot']
        if (type(value) is not dict or not provenance.valid_snapshot(value,module_name=MODULE,qualname=POINTS[endpoint],
                source_sha256=pin['sha256'],body_code_sha256=value.get('body_code_sha256'),context=context,latest_ns=latest_ns)):
            raise ValueError('C_RESPONSE_LOADED_SNAPSHOT_CHANGED')
        if value['selected_current_body_file_correspondence'] and value['source_file_identity'][5]!=pin['size']:
            raise ValueError('C_RESPONSE_LOADED_SNAPSHOT_CHANGED')
        snapshots.append(value)
    a,b=snapshots
    stable=bool(a['selected_current_body_file_correspondence'] and b['selected_current_body_file_correspondence']
        and a['finished_ns']<=b['started_ns'] and all(a[k]==b[k] for k in ('source_sha256','body_code_sha256',
            'compiled_body_code_sha256','selected_path_sha256','source_file_identity','module_table_scope')))
    return {'schema':'guard-sglang-loaded-response-pair-review/1','version':version,'endpoint':endpoint,
        'before_sha256':sha256_hex(canonical_json(before)),'after_sha256':sha256_hex(canonical_json(after)),
        'same_loaded_body_file_observed_at_both_reads':stable,
        'data_scope':a['module_table_scope'] if a['module_table_scope']==b['module_table_scope'] else 'mixed_unusable',
        'gaps':sorted({s['gap'] for s in snapshots if s['gap'] is not None}),
        'same_request_attribution_verified':False,'actual_handler_execution_verified':False,
        'option_parsing_or_application_verified':False,'actual_actor_authority_verified':False,'whole_check_verified':False}


def recipe_files():
    from ..native_b import source_provenance,renderer_provenance
    from . import sglang_audit_auth_preparation,sglang_audit_auth_sensor,sglang_model_selection_sensor,asset_sources
    return {Path(__file__),Path(source_provenance.__file__),Path(renderer_provenance.__file__),
        *[Path(m.__file__) for m in (sglang_audit_auth_preparation,sglang_audit_auth_sensor,sglang_model_selection_sensor,asset_sources)],
        Path(__file__).parent/'assets/sglang_audit_auth_sources.json'}
