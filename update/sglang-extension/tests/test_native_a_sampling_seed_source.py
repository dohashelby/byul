"""Linux original FD/code preflight on fixed git bytes, uncalled engine code."""
from pathlib import Path
import os,types
import pytest
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_processing import processing_source_release,MODULE
from guard_sglang.native_a.sglang_reuse_a_sampling_seed import prepare_seed_site,seed_site_descriptor,HELPERS,PARENTS


def functions(tmp_path,version,*,name='sampler.py',mutated=False):
    root=Path(os.environ['BYUL_A_PROCESSING_SOURCE_ROOT'])/version/'python'
    pin=processing_source_release(version);raw=(root/pin['path']).read_bytes()
    assert len(raw)==pin['bytes'] and sha256_hex(raw)==pin['sha256']
    path=tmp_path/name;path.write_bytes(raw+b'\n' if mutated else raw)
    codes={}
    def visit(code):
        codes[code.co_qualname]=code
        for value in code.co_consts:
            if type(value) is types.CodeType:visit(value)
    # Only compile. Never execute the module/class/helper/engine source.
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    ns={'__name__':MODULE};parents={p:types.FunctionType(codes[p],ns) for p in PARENTS}
    helpers={p:types.FunctionType(codes[p],ns) for p in HELPERS}
    return path,parents,helpers


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('depth',[0,1,2])
def test_actual_Linux_fd_and_loaded_code_preflight_accepts_all_fixed_helpers_and_finite_passive_unwrap(version,depth,tmp_path):
    path,parents,helpers=functions(tmp_path,version)
    def wrapper(original):
        def unchanged(*args,**kwargs):return original(*args,**kwargs)
        unchanged.__wrapped__=original
        return unchanged
    for point,original in helpers.items():
        selected=original
        for _ in range(depth):selected=wrapper(selected)
        site=prepare_seed_site(selected,parents,version=version,point=point,source_path=str(path),code_digest=code_digest)
        assert site.code is original.__code__ and site.module==MODULE and site.point==point
        assert len(site.wrapper_codes)==depth and all(p.calls for p in site.parents)
        assert seed_site_descriptor(site)['producer_authenticated'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_changed_source_bytes_are_rejected_without_turning_off_fd_or_code_verifier(version,tmp_path):
    path,parents,helpers=functions(tmp_path,version,mutated=True)
    with pytest.raises(ValueError,match='SOURCE_BYTES_UNMATCHED'):
        prepare_seed_site(helpers['sampling_from_probs_torch'],parents,version=version,point='sampling_from_probs_torch',
            source_path=str(path),code_digest=code_digest)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_source_bytes_through_a_symlink_do_not_grant_original_source_identity(version,tmp_path):
    path,parents,helpers=functions(tmp_path,version)
    alias=tmp_path/'alias.py';alias.symlink_to(path)
    with pytest.raises(ValueError,match='SOURCE_OR_ABI_UNSUPPORTED'):
        prepare_seed_site(helpers['sampling_from_probs_torch'],parents,version=version,point='sampling_from_probs_torch',
            source_path=str(alias),code_digest=code_digest)


def test_cycle_or_third_wrapper_is_an_explicit_ABI_gap_not_general_unwrapping(tmp_path):
    path,parents,helpers=functions(tmp_path,'0.5.23')
    original=helpers['multinomial_with_seed'];original.__wrapped__=original
    with pytest.raises(ValueError,match='WRAPPER_ABI_UNSUPPORTED'):
        prepare_seed_site(original,parents,version='0.5.23',point='multinomial_with_seed',source_path=str(path),code_digest=code_digest)
    del original.__wrapped__
    selected=original
    for _ in range(3):
        def wrapper(*args,**kwargs):return None
        wrapper.__wrapped__=selected;selected=wrapper
    with pytest.raises(ValueError,match='WRAPPER_ABI_UNSUPPORTED'):
        prepare_seed_site(selected,parents,version='0.5.23',point='multinomial_with_seed',source_path=str(path),code_digest=code_digest)
