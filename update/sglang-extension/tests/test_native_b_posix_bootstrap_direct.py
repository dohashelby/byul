"""Stdlib-only direct POSIX subsets; no installed Guard/engine needed."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


def main():
    if os.name!='posix':raise RuntimeError('OWNED_POSIX_DIRECT_REQUIRED')
    root=Path(__file__).resolve().parents[1]
    source=root/'src/guard_sglang/native_b'
    output=Path(sys.argv[1]).absolute()
    if not output.is_dir():raise RuntimeError('OWNED_OUTPUT_DIRECTORY_REQUIRED')
    # Windows-backed mounts do not supply the required Linux mode semantics.
    # Fixture bytes live only in this newly created private native directory;
    # the result is delivered to the role's nominated output directory.
    directory=Path(tempfile.mkdtemp(prefix='owned-native-b-'))
    namespace={'os':os,'Path':Path,'re':re,'stat':stat,
        'sha256_hex':lambda raw:hashlib.sha256(raw).hexdigest()}
    pins=[]
    for filename,function in [('supply.py','write_assets_bundle'),('review.py','read_pinned_recording')]:
        raw=(source/filename).read_bytes();tree=ast.parse(raw)
        nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==function]
        assert len(nodes)==1
        exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source/filename),'exec'),namespace)
        pins.append({'file':filename,'sha256':hashlib.sha256(raw).hexdigest(),'function':function})
    helper=b'EXAMPLE_HELPER=True\n'
    sensor=b'def install(*,helper,allow_sealed):return helper.EXAMPLE_HELPER and allow_sealed\n'
    target=directory/'private-bundle'
    namespace['write_assets_bundle']({'guard_request_identity_sensor.py':helper,
        'guard_initialization_sensor.py':sensor,'journal.jsonl':b'EXAMPLE\n'},
        {'EXAMPLE-key.json':b'EXAMPLE-private-fixture'},target)
    assert stat.S_IMODE(target.stat().st_mode)==0o700
    assert stat.S_IMODE((target/'EXAMPLE-key.json').stat().st_mode)==0o600
    assert (target/'EXAMPLE-key.json').stat().st_uid==os.getuid()
    raw=namespace['read_pinned_recording'](target/'journal.jsonl',hashlib.sha256(b'EXAMPLE\n').hexdigest())
    assert raw==b'EXAMPLE\n'
    try:namespace['read_pinned_recording'](target/'journal.jsonl','0'*64)
    except ValueError:pass
    else:raise AssertionError('changed pin accepted')
    bootstrap=(source/'assets/startup_bootstrap.py.txt').read_bytes()
    scope={'__name__':'_owned_EXAMPLE_native_bootstrap'}
    exec(compile(bootstrap,'EXAMPLE-bootstrap','exec'),scope)
    scope.update(ROOT=target,HELPER_SHA256=hashlib.sha256(helper).hexdigest(),
        SENSOR_SHA256=hashlib.sha256(sensor).hexdigest())
    result=scope['install']()
    assert result['installed'] and result['source_verified']
    assert scope['install']()['reason']=='already_installed_this_process'
    assert scope['install']()['engine_source_modules_absent_at_install'] is True
    for filename in ('guard_request_identity_sensor.py','guard_initialization_sensor.py'):
        isolated={'__name__':'_owned_EXAMPLE_changed_source'}
        exec(compile(bootstrap,'EXAMPLE-bootstrap','exec'),isolated)
        isolated.update(ROOT=target,HELPER_SHA256=hashlib.sha256(helper).hexdigest(),
            SENSOR_SHA256=hashlib.sha256(sensor).hexdigest())
        saved=(target/filename).read_bytes();(target/filename).write_bytes(b'EXAMPLE_changed=True\n')
        rejected=isolated['install']()
        assert not rejected['installed'] and rejected['reason'] in ('bootstrap_helper_source_unverified','bootstrap_sensor_source_unverified')
        (target/filename).write_bytes(saved)
    report={'schema':'guard-native-b-owned-posix-direct/1','example_only':True,
        'runtime':sys.version.split()[0],'directory_mode_0700':True,'private_mode_0600':True,
        'pinned_read_and_changed_pin_rejection':True,'pinned_private_bootstrap_example':True,
        'source_functions':pins,'bootstrap_sha256':hashlib.sha256(bootstrap).hexdigest(),
        'whole_package_import_test':False,'real_sglang_observer_installed':False,
        'engine_started':False,'gpu_execution':False}
    path=output/(directory.name+'-direct-result.json');path.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'result_file':str(path),'result':report}))


if __name__=='__main__':main()
