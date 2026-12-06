"""Owner-only preparation must reject what its saved-source reader rejects."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c.owned_inputs import prepare_owned_inputs
from guard_sglang.native_c.sglang_audit_auth_stored_originals import review_installed_source_before_get
from test_native_c_owned_inputs import inputs


CHANGES=('source_inventory','asset_count_bool','missing_private_metadata','private_metadata_mismatch',
    'runtime_qualification','producer_admission','private_count_negative','unknown_asset_field')


def changed(version,change):
    kw=inputs(version);a=kw['installed_assessment'];assets=a['asset_comparison']
    if change=='source_inventory':a['source_comparison']['inventory_sha256']='not-a-hash'
    elif change=='asset_count_bool':assets['asset_count']=True
    elif change=='missing_private_metadata':assets.pop('private_key_metadata_match')
    elif change=='private_metadata_mismatch':assets['private_key_metadata_match']=False
    elif change=='runtime_qualification':assets['runtime_qualified']=True
    elif change=='producer_admission':assets['native_producer_registered']=True
    elif change=='private_count_negative':assets['private_file_count']=-1
    else:assets['unexpected']='EXAMPLE-metadata'
    return kw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('change',CHANGES)
def test_pre_request_inputs_reject_incomplete_or_promoted_assessment(version,change):
    kw=changed(version,change);before=deepcopy(kw['installed_assessment'])
    with pytest.raises(ValueError,match='SGLANG_OWNED_INSTALLED_ASSESSMENT_REQUIRED'):prepare_owned_inputs(**kw)
    assert kw['installed_assessment']==before
    # Bind the changed report into a declared proof so the old reader tests
    # the assessment contract, rather than only detecting a scope hash mismatch.
    valid=prepare_owned_inputs(**inputs(version));scope=deepcopy(valid['scope'])
    scope['declaration_capture_sha256']=sha256_hex(canonical_json(before))
    engine=kw['target']['kubernetes']['engine']
    proof={'declared_scope':scope,'owned_pod_generation':{'pod_uid':engine['pod_uid'],
        'container_id':engine['container_id'],'engine_image_id':engine['image_id'],'node_name':engine['node']}}
    with pytest.raises(ValueError,match='STORED_SAVED_SOURCE_ASSESSMENT_INVALID'):
        review_installed_source_before_get(canonical_json(before),canonical_json(kw['target']),canonical_json(proof),
            env=kw['env'],target_sha256=scope['target_sha256'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_valid_input_preserves_same_assessment_bytes_and_original_reader_scope(version):
    kw=inputs(version);prepared=prepare_owned_inputs(**kw);a=kw['installed_assessment'];engine=kw['target']['kubernetes']['engine']
    proof={'declared_scope':prepared['scope'],'owned_pod_generation':{'pod_uid':engine['pod_uid'],
        'container_id':engine['container_id'],'engine_image_id':engine['image_id'],'node_name':engine['node']}}
    result=review_installed_source_before_get(canonical_json(a),canonical_json(kw['target']),canonical_json(proof),
        env=kw['env'],target_sha256=prepared['scope']['target_sha256'])
    assert prepared['originals']['installed_source_before_get']==canonical_json(a)
    assert result['assessment_canonical_sha256']==prepared['scope']['declaration_capture_sha256']
    assert result['same_declaration_and_generation_references']
    assert not result['capture_authority_verified'] and not result['current_live_source_verification']
    assert not prepared['dispatch_performed'] and not prepared['actor_authenticated'] and not prepared['whole_check_verified']
