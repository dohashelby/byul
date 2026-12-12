"""Host assets for the selected current Relay observation, no installation."""
from pathlib import Path
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex


def response_identity_source_bundle():
    from .sglang_reuse_a_response_ids import RELAY_CANDIDATE_SHA256,IDENTITY_SHA256,INPUT_SHA256
    root=Path(__file__).parent;assets={}
    for name,digest in (('sglang_reuse_a_response_ids.py',None),('sglang_reuse_a_identity_sensor.py',IDENTITY_SHA256),
            ('sglang_reuse_a_input_path_sensor.py',INPUT_SHA256)):
        assets['owned_a/'+name]=dependency(root/name,digest)
    return dict(schema='guard-sglang-response-id-source-bundle/1',assets=assets,
        required_assets={n:dict(bytes=len(raw),sha256=sha256_hex(raw)) for n,raw in assets.items()},
        Relay_candidate=dict(path='serving_runtime/gateway/relay.py',sha256=RELAY_CANDIDATE_SHA256,
            bytes=47613,source_status='LOCAL_CHECKOUT_RAW_CANDIDATE',installed_image_bytes_verified=False),
        target_API='owned_a.sglang_reuse_a_response_ids.install_response_ids(actual_app._relay, binding=current_case_binding, key=same_private_key, version=selected_version, gateway_image=fixed_image, context_provider=actual_current_Gateway_context, source_receipt_sha256=actual_install_receipt_sha, emit=protected_metadata_sink)',
        installed=False,engine_response_consumption_verified=False,whole_scope_complete=False)
