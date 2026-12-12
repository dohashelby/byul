"""REQ05 C-side session declarations stay preparation-only and A-pin identical."""
import pytest

from guard_sglang.native_a.sglang_reuse_a_model_grant_originals import (
    AUTH,HTTP_SERVER,RUNNER,SELECTOR,TOKENIZER,receiving_path_pins as a_paths)
from guard_sglang.native_c import sglang_model_selection_preparation as selected


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_c_session_declares_each_receiving_path_pin_without_claiming_original_binding(version):
    assets,private,prepared=selected.candidate_session(version)
    assert prepared['receiving_path_source_hashes']==a_paths(version)
    assert set(prepared['receiving_path_source_hashes'])=={AUTH,SELECTOR,TOKENIZER,RUNNER,HTTP_SERVER}
    assert prepared['grant_original_binding_prepared'] is False
    assert prepared['receiving_path_originals_verified'] is False
    assert prepared['grant_original_inputs']==['environment_original','target_original',
        'gateway_model_inventory_row','gateway_auth_review_original','receiving_path_source_originals']
    assert prepared['bootstrap_integrated'] is False and prepared['runtime_qualified'] is False
    assert prepared['whole_check_complete'] is False
    assert selected.validate_session(prepared)==assets
    changed={**prepared,'receiving_path_source_hashes':{}}
    with pytest.raises(ValueError,match='SESSION_UNVERIFIED'):selected.validate_session(changed)
