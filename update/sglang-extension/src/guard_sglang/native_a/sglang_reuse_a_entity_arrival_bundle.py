"""Host-only exact extra target assets, no install or receiver authority."""
from pathlib import Path
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex


def entity_arrival_source_bundle():
    from .sglang_reuse_a_source_bundle import identity_source_bundle
    from .sglang_reuse_a_response_bundle import response_identity_source_bundle
    from .sglang_reuse_a_gateway_image_sources import gateway_image_source_bundle
    assets={}
    for bundle in (identity_source_bundle(include_sealed=False),response_identity_source_bundle(),gateway_image_source_bundle()):
        for name,raw in bundle['assets'].items():
            if name in assets and assets[name]!=raw:raise ValueError('SGLANG_ENTITY_ASSET_CONFLICT')
            assets[name]=raw
    root=Path(__file__).parent
    for name in ('sglang_reuse_a_entity_arrival.py','sglang_reuse_a_gateway_case_binding.py',
                 'sglang_reuse_a_gateway_permits.py','sglang_reuse_a_response_ids.py','sglang_reuse_a_recording_context.py'):
        assets['owned_a/'+name]=dependency(root/name,None)
    return dict(schema='guard-sglang-entity-arrival-source-bundle/1',assets=assets,
        required_assets={n:dict(sha256=sha256_hex(raw),bytes=len(raw)) for n,raw in assets.items()},
        installed=False,registered_receiver=False,producer_authenticated=False,whole_scope_complete=False)


def prepare_entity_arrival_receiver(plan,prepared,*,http_source_sha256,source_receipt_sha256):
    from .sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan
    from .sglang_reuse_a_input_preparation import validate_session
    from .sglang_reuse_a_send_wait import _hash
    validate_session(prepared)
    key='input-path-req08-key.json'
    if (type(plan) is not SglangReuseAIdentityPlan or prepared['slot']!='req08' or prepared['version']!=plan.scope['version']
            or prepared.get('cohort_selection_scopes')!=plan.scopes
            or prepared['private_files'][key]['sha256']!=plan.scope['identity_session_sha256']
            or not _hash(http_source_sha256) or not _hash(source_receipt_sha256)):
        raise ValueError('SGLANG_ENTITY_RECEIVER_PREPARATION_UNMATCHED')
    bundle=entity_arrival_source_bundle();name='owned_a/sglang_reuse_a_entity_receiver_bootstrap.py'
    raw=dependency(Path(__file__).with_name(Path(name).name),None)
    assets={**bundle['assets'],name:raw};pins={n:dict(sha256=sha256_hex(b),bytes=len(b)) for n,b in assets.items()}
    recipe=dict(schema='guard-sglang-independent-reader-bootstrap/1',session=prepared['session'],version=prepared['version'],
        scopes=prepared['cohort_selection_scopes'],case_bindings={n:plan.request(n).case_binding_sha256 for n in plan.cases},
        stream_modes=dict(plan.stream_modes),key_filename=key,key_sha256=prepared['private_files'][key]['sha256'],
        http_source_sha256=http_source_sha256,source_receipt_sha256=source_receipt_sha256,required_assets=pins)
    return dict(schema='guard-sglang-independent-reader-preparation/1',assets=assets,recipe=recipe,
        target_entrypoint='owned_a.sglang_reuse_a_entity_receiver_bootstrap.IdentityArrivalReceiverBootstrap',
        required_private_files={key:dict(prepared['private_files'][key])},
        source_qualified=False,registered_receiver=False,whole_scope_complete=False)
