"""Real own Linux executable mapping + own fixture bytes; no engine/GPU."""
from pathlib import Path
import json
import os
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from guard_sglang.native_b import artifacts as host,artifact_observation as reader,installation_observation,process_observation


def run(version,output):
    parent=Path(tempfile.mkdtemp(prefix='owned-native-b-artifacts-'));fixture=parent/'entrypoint.py'
    fixture.write_bytes(b"raise RuntimeError('EXAMPLE-never-execute-this-entrypoint')\n")
    executable=Path(os.readlink('/proc/self/exe'))
    # Expected values are explicitly EXAMPLE checksums of this local test, not live image approval.
    executable_sha=reader.sha(executable.read_bytes());context=process_observation.inspect_process(os.getpid())['context']
    c={'schema':'guard-sglang-selected-artifact-input/1','version':version,'environment_sha256':'a'*64,
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'image_proof_sha256':'e'*64,
        'input_kind':'EXAMPLE','expected_context':context,'expected_mount_namespace':os.stat('/proc/self/ns/mnt').st_ino,
        'roots':{'fixture':str(parent),'native':str(executable.parent)},'total_file_bytes':268435456,
        'artifacts':[{'root':'fixture','relative':fixture.name,'role':'entrypoint','sha256':reader.sha(fixture.read_bytes()),'max_bytes':1024,'require_executable_mapping':False},
            {'root':'native','relative':executable.name,'role':'native_dependency','sha256':executable_sha,'max_bytes':134217728,'require_executable_mapping':True}]}
    helper=Path(installation_observation.__file__).read_bytes();process=Path(process_observation.__file__).read_bytes()
    packet=reader.collect_artifacts(c,installation_source=helper,process_source=process);recipe=host.artifact_contract(c)
    envelope={'source_before_sha256':host.SOURCE_SHA256,'source_after_sha256':host.SOURCE_SHA256,
        'installation_source_before_sha256':reader.INSTALLATION_SHA256,'installation_source_after_sha256':reader.INSTALLATION_SHA256,
        'process_source_before_sha256':installation_observation.PROCESS_SHA256,'process_source_after_sha256':installation_observation.PROCESS_SHA256,
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    candidate=recipe['project'](envelope)
    assert candidate['collection_usable'] and candidate['all_selected_declared_digests_match'],packet['gaps']
    assert packet['artifacts'][1]['mapped_through_collection'] and packet['artifacts'][1]['file']['elf_magic_observed']
    assert packet['unselected_executable_file_count']>0 and not candidate['whole_dependency_scope_verified']
    assert not candidate['actual_native_calls_or_content_consumption_verified']
    assert 'never-execute' not in json.dumps(candidate)
    c['artifacts'][1]['max_bytes']=1
    bounded=reader.collect_artifacts(c,installation_source=helper,process_source=process)
    assert not bounded['selected_files_complete'] and bounded['artifacts'][0]['file']
    assert bounded['artifacts'][1]['gap']=='SELECTED_ARTIFACT_FILE_BUDGET_EXCEEDED' and bounded['artifacts'][1]['file'] is None
    c['artifacts'][1]['max_bytes']=134217728;c['total_file_bytes']=fixture.stat().st_size
    total_bounded=reader.collect_artifacts(c,installation_source=helper,process_source=process)
    assert total_bounded['artifacts'][1]['gap']=='SELECTED_ARTIFACT_TOTAL_BUDGET_EXCEEDED'
    c['expected_context']={**context,'start_ticks':context['start_ticks']+1}
    wrong_actor=reader.collect_artifacts(c,installation_source=helper,process_source=process)
    assert wrong_actor['gaps']==['ARTIFACT_CURRENT_ACTOR_MISMATCH'] and not wrong_actor['artifacts']
    output.write_text(json.dumps({'schema':'byul-native-b-artifact-direct/1','origin':'EXAMPLE','version':version,
        'fixture_directory':str(parent),'normal':candidate,'bounded':bounded,'total_bounded':total_bounded,
        'wrong_actor':wrong_actor,'engine_or_GPU_called':False},sort_keys=True),encoding='utf-8')


if __name__=='__main__':run(sys.argv[1],Path(sys.argv[2]))
