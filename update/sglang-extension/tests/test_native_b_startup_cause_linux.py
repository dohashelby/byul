"""POSIX private-asset gates/default byte parity; no engine or signal."""
from pathlib import Path
import hashlib
import ast
import re
import json
import os
import stat
import sys
import tempfile
import types
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
from guard_sglang.native_b import startup_cause_sensor as sensor


def main(version,output,before):
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-cause-'))
    source=Path(__file__).resolve().parents[1]/'src/guard_sglang/native_b'
    scope={'os':os,'Path':Path,'stat':stat,'re':re,'sha256_hex':lambda raw:hashlib.sha256(raw).hexdigest()}
    tree=ast.parse((source/'supply.py').read_bytes())
    fn=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='write_assets_bundle']
    exec(compile(ast.Module(body=fn,type_ignores=[]),'B31-actual-write_assets_bundle','exec'),scope)
    private={'startup-cause-key.json':json.dumps({'schema':'guard-sglang-startup-cause-key/1','key_hex':os.urandom(32).hex()},sort_keys=True,separators=(',',':')).encode()}
    assets={'guard_startup_bootstrap.py':(source/'assets/startup_bootstrap.py.txt').read_bytes()}
    bundle=root/'bundle';scope['write_assets_bundle'](assets,private,bundle)
    path=bundle/'startup-cause-key.json';expected=hashlib.sha256(private[path.name]).hexdigest()
    assert stat.S_IMODE(path.stat().st_mode)==0o600 and sensor._read(path,expected,private=True)==private[path.name]
    try:sensor._read(path,'0'*64,private=True)
    except ValueError:pass
    else:raise AssertionError('wrong private byte pin accepted')
    public=root/'ordinary-mode.json';fd=os.open(public,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as stream:stream.write(private[path.name])
    try:sensor._read(public,expected,private=True)
    except ValueError:pass
    else:raise AssertionError('wrong private mode accepted')
    def bootstrap_namespace(raw):
        tree=ast.parse(raw)
        selected=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='observer_bootstrap_contract'
            or isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='RECIPES' for t in n.targets)]
        namespace={'re':re,'sha256_hex':lambda raw:hashlib.sha256(raw).hexdigest()}
        exec(compile(ast.Module(body=selected,type_ignores=[]),'B31-selected-bootstrap-functions','exec'),namespace)
        return namespace
    old_boot_source=(before/'sglang-extension/src/guard_sglang/native_b/bootstrap.py').read_bytes()
    old_boot=bootstrap_namespace(old_boot_source);bootstrap=bootstrap_namespace((source/'bootstrap.py').read_bytes())
    for kind in ('graph','profiler','profiler_session'):
        assert old_boot['observer_bootstrap_contract'](kind)==bootstrap['observer_bootstrap_contract'](kind)
    # Cover the preloaded boundary of the unchanged POSIX startup bootstrap.
    scope={'__name__':'_owned_B31_preloaded_fixture'}
    exec(compile(assets['guard_startup_bootstrap.py'],'B31-default-startup-bootstrap','exec'),scope)
    scope['sys']=types.SimpleNamespace(modules={'sglang.srt':types.ModuleType('_owned_unused_module')})
    assert scope['install']()['reason']=='engine_source_module_already_loaded'
    # The new selected bootstrap also rejects utils loaded before installation.
    contract=bootstrap['observer_bootstrap_contract']('startup_cause',expected_key_sha256=expected)
    scope={};exec(compile(contract['source'],'B31-cause-bootstrap','exec'),scope)
    scope['sys']=types.SimpleNamespace(modules={'sglang.utils':types.ModuleType('_owned_unused_module')},
        platform=sys.platform,version_info=sys.version_info)
    result=scope[contract['entry']]();assert not result['installed'] and result['reason']=='engine_source_module_already_loaded'
    output.write_text(json.dumps({'schema':'byul-native-b31-linux-private-and-parity/1','version':version,'input_origin':'EXAMPLE',
        'private_asset_read_and_wrong_hash_mode_rejections':True,'AST_selected_function_test':True,'whole_package_import_test':False,
        'three_existing_bootstrap_contracts_identical':True,'old_and_new_preloaded_boundaries':True,
        'python':sys.version.split()[0],'real_engine_or_GPU_called':False,
        'before_bootstrap_sha256':hashlib.sha256(old_boot_source).hexdigest(),
        'new_sensor_sha256':hashlib.sha256(Path(sensor.__file__).read_bytes()).hexdigest()},sort_keys=True),encoding='utf8')


if __name__=='__main__':main(sys.argv[1],Path(sys.argv[2]),Path(sys.argv[3]))
