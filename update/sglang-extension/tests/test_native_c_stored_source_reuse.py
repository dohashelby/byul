"""Frozen pre-refactor source projections and existing handler decoder reused."""
import json
from pathlib import Path
import pytest
from test_native_c_owned_support import FIX
from guard_sglang.native_c.owned_contract_probe import probe_store_observation_contract
from guard_sglang.native_c.stored_retrieval_support import probe_stored_retrieval_support


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_handler_contract_is_reused_without_changing_the_frozen_source_projection(version):
    old=json.loads(Path(__file__).with_name('fixtures').joinpath('native_c_stored_retrieval_support_golden.json').read_bytes())
    row,=[r for r in old['rows'] if r['version']==version]
    result=probe_stored_retrieval_support(version,FIX/version)
    contract=probe_store_observation_contract(version,FIX/version)['selected_handlers']['read']
    assert result==row['review']
    assert result['native_retrieve_contract']['native_argument_names_without_self']==contract['parameters']
    assert result['native_retrieve_contract']['native_store_get_key_argument']==contract['store_lookup_key_parameter']
    assert not result['actual_loaded_app_source_verified'] and not result['whole_check_verified']
