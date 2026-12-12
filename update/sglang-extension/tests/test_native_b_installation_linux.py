"""Direct stdlib Linux fixture: real files/process/mounts, no engine package."""
from pathlib import Path
import hashlib
import json
import os
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from guard_sglang.native_b import installation as host,installation_observation as reader,process_observation


def run(version,output):
    parent=Path(tempfile.mkdtemp(prefix='owned-native-b-installation-'));packages=parent/'site-packages';packages.mkdir()
    dist=packages/('sglang-'+version+'.dist-info');dist.mkdir()
    contents={'METADATA':('Metadata-Version: 2.1\nName: sglang\nVersion: '+version+'\nRequires-Dist: EXAMPLE-dependency>=1\n\n').encode(),
        'WHEEL':b'Wheel-Version: 1.0\n','RECORD':b'EXAMPLE.py,,\n',
        'entry_points.txt':b'[console_scripts]\nsglang = EXAMPLE_private_module:never_execute\n',
        'direct_url.json':b'{"url":"https://EXAMPLE-private-credential.invalid/local"}'}
    for name,raw in contents.items():(dist/name).write_bytes(raw)
    (packages/'EXAMPLE-module.py').write_text("raise RuntimeError('NEVER_IMPORT_OR_EXECUTE')\n")
    (packages/'unsafe-example.pth').write_text("import EXAMPLE_private_module_that_does_not_exist\n")
    actor=process_observation.inspect_process(os.getpid())['context']
    config={'schema':'guard-sglang-installation-input/1','version':version,'environment_sha256':'a'*64,'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'input_kind':'EXAMPLE','expected_context':actor,
        'expected_mount_namespace':os.stat('/proc/self/ns/mnt').st_ino,
        'roots':[{'id':'packages','path':str(packages),'metadata':True}],
        'source_files':[{'root':'packages','relative':'EXAMPLE-module.py','sha256':reader.sha((packages/'EXAMPLE-module.py').read_bytes())}],
        'approved_distributions':{'sglang':{'version':version,'files':{k:reader.sha(v) for k,v in contents.items()}}}}
    helper=Path(process_observation.__file__).read_bytes();recipe=host.installation_contract(config)
    before_modules=set(sys.modules);packet=reader.collect_installation(config,process_source=helper)
    envelope={'source_before_sha256':host.SOURCE_SHA256,'source_after_sha256':host.SOURCE_SHA256,
        'process_source_before_sha256':reader.PROCESS_SHA256,'process_source_after_sha256':reader.PROCESS_SHA256,
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    candidate=recipe['project'](envelope,launch_argv_sha256='7'*64)
    assert packet['inventory_complete'] and packet['metadata_approval_match'],packet['gaps']
    assert candidate['collection_usable'] and candidate['comparison'] and not candidate['whole_scope_complete']
    assert not any(name.startswith(('sglang','torch','EXAMPLE_private')) for name in set(sys.modules)-before_modules)
    assert packet['pth_files'][0]['executable_import_line_present']
    assert 'EXAMPLE-private-credential' not in json.dumps(candidate) and 'never_execute' not in json.dumps(candidate)
    # Same approved fixture, changed bytes are detected; no module is invoked.
    original=contents['METADATA'];(dist/'METADATA').write_bytes(original.replace(version.encode(),b'9.9.9'))
    changed=reader.collect_installation(config,process_source=helper)
    assert changed['inventory_complete'] and not changed['metadata_approval_match']
    # Required missing file is an explicit coverage gap with existing facts retained.
    (dist/'WHEEL').unlink();missing=reader.collect_installation(config,process_source=helper)
    assert not missing['inventory_complete'] and missing['distributions'] and 'REQUIRED_DISTRIBUTION_FILE_MISSING' in missing['gaps']
    (dist/'WHEEL').write_bytes(contents['WHEEL']);duplicate=packages/'sglang-EXAMPLE-duplicate.dist-info';duplicate.mkdir()
    for name,raw in contents.items():(duplicate/name).write_bytes(raw)
    ambiguous=reader.collect_installation(config,process_source=helper)
    assert not ambiguous['inventory_complete'] and 'DISTRIBUTION_IDENTITY_AMBIGUOUS' in ambiguous['gaps']
    # The selected file is only our harmless fixture; a symlink must not be read.
    link=packages/'link.py';link.symlink_to(packages/'EXAMPLE-module.py')
    config['source_files'][0]['relative']='link.py'
    linked=reader.collect_installation(config,process_source=helper)
    assert not linked['inventory_complete'] and 'SELECTED_SOURCE_FILE_UNVERIFIED' in linked['gaps']
    output.write_text(json.dumps({'schema':'byul-native-b-installation-direct/1','version':version,'origin':'EXAMPLE',
        'actual_engine_or_Safetensors_imported':False,'fixture_directory':str(parent),
        'normal_candidate':candidate,'changed':changed,'missing':missing,'ambiguous':ambiguous,'symlink':linked},sort_keys=True),encoding='utf-8')


if __name__=='__main__':run(sys.argv[1],Path(sys.argv[2]))
