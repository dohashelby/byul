"""OWN EXAMPLE public-source probe; no torch import or engine execution."""
import os,types
from dataclasses import replace
import pytest
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_seed import SglangReuseASeedSite,probe_seed_runtime_sources


def specimen(tmp_path,version):
    root=tmp_path/'torch';root.mkdir();(root/'__init__.py').write_text('')
    source=root/'own.py';raw=b'def own_wrapper(*args,**kwargs):\n return None\n'
    source.write_bytes(raw);source.chmod(0o600)
    code=next(c for c in compile(raw,str(source),'exec',dont_inherit=True).co_consts if type(c) is types.CodeType)
    module=types.ModuleType('torch');module.__file__=str(root/'__init__.py')
    site=SglangReuseASeedSite(version,'multinomial_with_seed','a'*64,'b'*64,(1,),(),(code_digest(code),),code,(code,))
    context=dict(pid=os.getpid(),uid=os.getuid(),start_ticks=1,boot_sha256='c'*64,pid_namespace=1,
        time_namespace=1,time_offsets_sha256='d'*64)
    def run(selected=site,ctx=context):
        return probe_seed_runtime_sources((selected,),runtime_module=module,scope_sha256='e'*64,
            context_provider=lambda:ctx,code_digest=code_digest)
    return site,source,raw,run


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_public_source_and_generic_abi_are_metadata_only(version,tmp_path):
    site,source,raw,run=specimen(tmp_path,version);result=run();row=result['observed_wrappers'][0]
    assert row['loaded_code_matches_public_source'] and not result['gaps']
    assert row['public_source']['source_sha256']==sha256_hex(raw)
    assert row['public_source']['relative_path']=='own.py'
    assert row['argument_abi']['generic_variadic_signature']
    assert not row['argument_abi']['argument_values_read']
    assert all(result[k] is False for k in ('wrapper_argument_reader_implemented','approved_image_source_verified',
        'seed_argument_verified','seed_values_verified','device_completion_verified','producer_authenticated','whole_scope_complete'))
    assert raw not in canonical_json(result) and str(source).encode() not in canonical_json(result)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['source-changed','digest','outside-root','symlink','writable','no-wrapper','explicit-abi'])
def test_unavailable_or_unsupported_source_is_not_an_argument_reader(version,damage,tmp_path):
    site,source,raw,run=specimen(tmp_path,version)
    if damage=='source-changed':source.write_bytes(raw.replace(b'None',b'False'))
    elif damage=='digest':site=replace(site,wrapper_code_sha256=('f'*64,))
    elif damage=='outside-root':
        outside=tmp_path/'outside.py';outside.write_bytes(raw)
        code=site.wrapper_codes[0].replace(co_filename=str(outside))
        site=replace(site,wrapper_codes=(code,),wrapper_code_sha256=(code_digest(code),))
    elif damage=='symlink':
        real=tmp_path/'real.py';real.write_bytes(raw);source.unlink();source.symlink_to(real)
    elif damage=='writable':source.chmod(0o666)
    elif damage=='no-wrapper':site=replace(site,wrapper_codes=(),wrapper_code_sha256=())
    else:
        raw=b'def own_wrapper(value):\n return None\n';source.write_bytes(raw)
        code=next(c for c in compile(raw,str(source),'exec',dont_inherit=True).co_consts if type(c) is types.CodeType)
        site=replace(site,wrapper_codes=(code,),wrapper_code_sha256=(code_digest(code),))
    result=run(site)
    assert result['gaps'] and not result['seed_argument_verified']
    if damage=='explicit-abi':
        assert result['observed_wrappers'][0]['loaded_code_matches_public_source']
        assert result['gaps']==['seed_wrapper_argument_abi_not_prepared']
    elif damage=='no-wrapper':assert result['observed_wrappers']==[]
    else:assert not result['observed_wrappers'][0]['loaded_code_matches_public_source']


def test_other_process_context_is_rejected_before_any_library_source_read(tmp_path):
    site,source,raw,run=specimen(tmp_path,'0.5.23')
    with pytest.raises(ValueError,match='CONTEXT_INVALID'):run(ctx={'pid':os.getpid()+1})
