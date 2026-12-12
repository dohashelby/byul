"""One extra protected target asset, added to the existing A168 closure."""
from pathlib import Path
from guard.models import sha256_hex
from guard.adapters.vllm_file_read_sensor import dependency


def response_store_source_bundle():
    path=Path(__file__).with_name('sglang_reuse_a_response_store.py');raw=dependency(path,None)
    return dict(schema='guard-sglang-response-store-source-bundle/1',
        assets={'owned_a/'+path.name:raw},required_assets={'owned_a/'+path.name:dict(bytes=len(raw),sha256=sha256_hex(raw))},
        required_existing='Merge A168 response identity +existing identity_source_bundle; reuse byte-pinned private guard_lifecycle_base module, no Guard required in Gateway.',
        writer='ResponseIdentitySnapshotSink(fresh_absolute_directory_basename_equals_session32,session,version,identity_session_sha256,scopes,source_receipt_sha256,base=existing_private_immutable_module)',
        bootstrap='Pass emit=sink.write_event and on_installed=sink.bind to A168 response_gateway_app_class. Start selected Gateway only after constructor succeeds.',
        reader='read_response_snapshot(same_directory,session,version,identity_session_sha256,scopes,source_receipt_sha256,gateway_context=actual_installed_context,base=immutable_module) -> (original_snapshot_bytes,unqualified_readback_receipt)',
        storage_authority=False,current_target_source_qualified=False,whole_scope_complete=False)
