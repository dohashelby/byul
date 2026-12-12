"""Own Linux private source/key files, cold Guard-free client preparation only."""
import json,os,subprocess,sys
from pathlib import Path
import http.client
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_identity_gateway_trials import setup

CHILD=r"""
import sys,json,types
from pathlib import Path
root=Path(sys.argv[1]);sys.path.insert(0,str(root))
from owned_a.sglang_reuse_a_entity_receiver_bootstrap import IdentityArrivalReceiverBootstrap
from owned_a import sglang_reuse_a_identity_sensor as helper
p=root/'guard_lifecycle_base.py';base=types.ModuleType('owned_private_base');base.__file__=str(p)
exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),base.__dict__)
helper.ROOT=root
recipe=json.loads((root/'recipe.json').read_bytes())
b=IdentityArrivalReceiverBootstrap(recipe,base=base,identity_helper=helper,root=str(root))
registry=b.install(emit=lambda event:None)
assert registry.snapshot()=={}
assert b.receipt['source_bytes_checked'] and b.receipt['key_file_checked']
assert b.receipt['registry_constructed'] and not b.receipt['actual_read_observed']
assert not b.receipt['producer_authenticated'] and not b.receipt['whole_scope_complete']
assert not b.receipt['http_source_checked_on_actual_registration']
try:b.install(emit=lambda event:None)
except ValueError as error:assert 'ALREADY_ATTEMPTED' in str(error)
else:raise AssertionError('bootstrap rearmed')
assert not any(n=='guard' or n.startswith('guard.') or n in {'guard_sglang','sglang','torch'} for n in sys.modules)
print(json.dumps(dict(receipt=b.receipt,registered_cases=len(registry.snapshot()))))
"""


def prepared(tmp_path,version):
    _,_,_,_,_,collector,*_=setup(tmp_path,version)
    bundle=evidence_contract('sglang_owned_identity_arrival_receiver_bootstrap',collector.plan,collector.prepared,http_source_sha256=sha256_hex(Path(http.client.__file__).read_bytes()),source_receipt_sha256='d'*64)
    root=tmp_path/'protected-client';root.mkdir(mode=0o700)
    for name,raw in bundle['assets'].items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    key=root/'input-path-req08-key.json';key.write_bytes(collector.private);key.chmod(0o600)
    (root/'recipe.json').write_bytes(canonical_json(bundle['recipe']))
    assert not bundle['registered_receiver'] and not bundle['source_qualified']
    return root,bundle,collector


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_installed_cold_Guard_free_bootstrap_checks_all_raw_assets_and_original_owned600_key(tmp_path,version):
    root,bundle,c=prepared(tmp_path,version)
    run=subprocess.run([sys.executable,'-I','-S','-c',CHILD,str(root)],cwd=tmp_path,capture_output=True,text=True)
    assert run.returncode==0,run.stderr
    receipt=json.loads(run.stdout);assert receipt['registered_cases']==0
    assert receipt['receipt']['key_sha256']==bundle['recipe']['key_sha256']
    assert receipt['receipt']['recipe_sha256']==sha256_hex(canonical_json(bundle['recipe']))
    assert c.private.hex() not in run.stdout


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['asset-missing','asset-changed','asset-symlink','key-mode','key-other-session'])
def test_missing_changed_private_source_or_key_cannot_construct_receiver(tmp_path,version,damage):
    root,bundle,c=prepared(tmp_path,version);asset=root/'sglang_serving_sources.json'
    # Change own inert installation data only, no target or engine execution.
    if damage=='asset-missing':asset.unlink()
    elif damage=='asset-changed':asset.write_bytes(asset.read_bytes()+b' ')
    elif damage=='asset-symlink':
        other=root/'own-catalog-copy';other.write_bytes(asset.read_bytes());asset.unlink();asset.symlink_to(other)
    elif damage=='key-mode':(root/'input-path-req08-key.json').chmod(0o644)
    else:
        raw=json.loads((root/'input-path-req08-key.json').read_bytes());raw['session']='f'*32
        (root/'input-path-req08-key.json').write_bytes(canonical_json(raw))
    run=subprocess.run([sys.executable,'-I','-S','-c',CHILD,str(root)],cwd=tmp_path,capture_output=True,text=True)
    assert run.returncode!=0 and not run.stdout
    assert c.private.hex() not in run.stderr
    assert ('SGLANG_ENTITY_RECEIVER' in run.stderr or 'SGLANG_REQUEST_IDENTITY_KEY_INVALID' in run.stderr
        or 'FileNotFoundError' in run.stderr or 'Too many levels' in run.stderr)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_foreign_prepared_membership_stops_before_any_target_install(tmp_path,version):
    root,bundle,c=prepared(tmp_path,version)
    c.prepared['cohort_selection_scopes']['0-before']['version']='0.5.22' if version=='0.5.23' else '0.5.23'
    with pytest.raises(ValueError):
        evidence_contract('sglang_owned_identity_arrival_receiver_bootstrap',c.plan,c.prepared,
            http_source_sha256='b'*64,source_receipt_sha256='d'*64)
