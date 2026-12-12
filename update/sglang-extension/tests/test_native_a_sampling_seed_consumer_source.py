"""Same-case source reducer regression on inert EXAMPLE helper observations."""
from dataclasses import replace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
from guard_sglang.native_a.sglang_reuse_a_sampling_processing import processing_source_release
from test_native_a_sampling_seed_consumption import specimen


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','different-source','missing-source','non-hash'])
def test_seed_consumer_requires_selected_release_source_not_just_a_hash(version,damage,tmp_path,monkeypatch):
    plan,name,original,expected,native,capture,stop,mode=specimen(tmp_path,monkeypatch,version)
    case=native['cases'][name];candidate=case['seed_helper_candidates'][0]
    assert candidate['helper_source_sha256']==processing_source_release(version)['sha256']
    if damage=='different-source':candidate['helper_source_sha256']='0'*64
    elif damage=='missing-source':candidate.pop('helper_source_sha256')
    elif damage=='non-hash':candidate['helper_source_sha256']=True
    # The EXAMPLE cap covers this changed specimen, not actual field data.
    capture=replace(capture,native_case_sha256=sha256_hex(canonical_json(case)))
    stop=replace(stop,native_case_sha256=capture.native_case_sha256)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    assert result['exposed_seed']['sampler_seed_consumption_verified'] is (damage=='none')
    assert result['source_argument_path_verified'] is (damage=='none')
    if damage!='none':assert 'sampling_actual_seed_consumer_unobserved' in result['gaps']
    assert not result['device_completion_verified'] and not result['whole_scope_complete']
