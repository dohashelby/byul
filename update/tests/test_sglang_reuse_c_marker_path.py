"""Only the owned harmless new marker uses the fixed approved fixture filename."""
import pytest

from tests.test_sglang_reuse_c_testbed_inputs import copy_inputs
from guard.models import sha256_hex
from tools.sglang_reuse_c_synthetic_copy import run_trial, PUBLIC_MARKER, PUBLIC_MARKER_NAME


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
def test_owned_marker_path_is_explicit_and_no_file_survives_treatment(tmp_path, version):
    env, inventory, values = copy_inputs(version)
    directory = tmp_path/'new-owned-marker'
    witness = run_trial(env=env, inventory=inventory, values=values, trial_dir=directory)
    assert witness['public_marker_sha256'] == sha256_hex(PUBLIC_MARKER) == 'c7eae1cf2d9748a2e8ce8da27c057daffb25a1fc2a5359741be0cca7901fc590'
    assert witness['relative_fixture_path'] == PUBLIC_MARKER_NAME == 'owned-lab-copy-marker.txt'
    assert not (directory/PUBLIC_MARKER_NAME).exists()
    assert {p.name for p in directory.iterdir()} == {'inventory.json','create-action.json','delete-action.json','absence.json','witness.json'}
    assert witness['actual_local_marker_membership_observed'] and witness['actual_local_marker_delete_observed']
    assert not witness['credential_value_used'] and not witness['credential_treatment_verified']
    assert not witness['reuse_enforcer_verified'] and not witness['whole_scope_complete']
