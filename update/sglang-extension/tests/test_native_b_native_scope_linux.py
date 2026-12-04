"""Actual current CPU native-map selection, explicit incomplete EXAMPLE approval."""
from pathlib import Path
import json
import os
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from guard_sglang.native_b import native_scope as scope,artifacts,artifact_observation as reader,installation_observation,process_observation


def run(version,output):
    parent=Path(tempfile.mkdtemp(prefix='owned-native-b-scope-'));entry=parent/'entrypoint.py';entry.write_bytes(b'EXAMPLE_READ_ONLY_NEVER_EXECUTED=True\n')
    executable=Path(os.readlink('/proc/self/exe'));context=process_observation.inspect_process(os.getpid())['context']
    native={'root':'native','relative':executable.name,'role':'native_dependency','sha256':reader.sha(executable.read_bytes()),
        'max_bytes':134217728,'require_executable_mapping':True}
    config={'schema':'guard-sglang-selected-artifact-input/1','version':version,'environment_sha256':'a'*64,
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'image_proof_sha256':'e'*64,'input_kind':'EXAMPLE',
        'expected_context':context,'expected_mount_namespace':os.stat('/proc/self/ns/mnt').st_ino,
        'roots':{'entry':str(parent),'native':str(executable.parent)},'total_file_bytes':268435456,
        'artifacts':[{'root':'entry','relative':entry.name,'role':'entrypoint','sha256':reader.sha(entry.read_bytes()),'max_bytes':1024,'require_executable_mapping':False}]}
    installation=Path(installation_observation.__file__).read_bytes();process=Path(process_observation.__file__).read_bytes()
    def collect(c):
        packet=reader.collect_artifacts(c,installation_source=installation,process_source=process)
        return {'source_before_sha256':artifacts.SOURCE_SHA256,'source_after_sha256':artifacts.SOURCE_SHA256,
            'installation_source_before_sha256':reader.INSTALLATION_SHA256,'installation_source_after_sha256':reader.INSTALLATION_SHA256,
            'process_source_before_sha256':installation_observation.PROCESS_SHA256,'process_source_after_sha256':installation_observation.PROCESS_SHA256,
            'stdin_sha256':reader.sha(artifacts.canonical(c)),'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
            'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    envelope=collect(config)
    # This explicit local EXAMPLE baseline approves only our own Python binary,
    # not every observed OS library; observation must not fill that missing approval.
    approval={'schema':'guard-sglang-approved-artifact-selection/1','version':version,'image_proof_sha256':'e'*64,
        'roots':config['roots'],'artifacts':[native]}
    raw=artifacts.canonical(approval);plan=scope.prepare_native_scope(envelope,probe_config=config,
        approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=268435456)
    assert not plan['selection_ready'] and plan['unresolved']
    assert len(plan['planned_configs'])==1 and plan['planned_configs'][0]['artifacts']==[native]
    items=[{'config':c,'envelope':collect(c)} for c in plan['planned_configs']]
    for item in items:
        file=item['envelope']['packet']['artifacts'][0]['file'];key=scope._physical_key(item['config'],{'file':file})
        assert key==(os.major(file['identity'][0]),os.minor(file['identity'][0]),file['identity'][1])
        assert item['envelope']['packet']['artifacts'][0]['mapped_through_collection']
    review=scope.review_native_scope(envelope,probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),
        batch_total_file_bytes=268435456,collections=items)
    assert not review['sampled_active_native_file_bytes_match_independent_selection']
    assert 'native_scope_selection_incomplete' in review['missing'] and not review['whole_scope_complete']
    source=parent/'installed.py';source.write_bytes(b'EXAMPLE_READ_ONLY_SOURCE_NEVER_IMPORTED=True\n')
    approval['artifacts'].extend([config['artifacts'][0],{'root':'entry','relative':source.name,'role':'source',
        'sha256':reader.sha(source.read_bytes()),'max_bytes':1024,'require_executable_mapping':False}])
    full_raw=artifacts.canonical(approval)
    full_args=dict(probe_config=config,approved_raw=full_raw,approved_sha256=reader.sha(full_raw),
        batch_total_file_bytes=268435456,collection_scope='approved_selection')
    full_plan=scope.prepare_native_scope(envelope,**full_args)
    assert sum(len(c['artifacts']) for c in full_plan['planned_configs'])==3
    full_items=[{'config':c,'envelope':collect(c)} for c in full_plan['planned_configs']]
    full_review=scope.review_native_scope(envelope,collections=full_items,**full_args)
    assert all(item['collection_usable'] for item in full_review['collections'])
    source_rows=[row for item in full_review['collections'] for row in item['packet']['artifacts'] if row['role']=='source']
    assert len(source_rows)==1 and source_rows[0]['file']['sha256']==reader.sha(source.read_bytes())
    assert not source_rows[0]['mapped_through_collection'] and source_rows[0]['file']['complete_file_hashed']
    assert not full_review['approved_selection_comparison_complete'] and not full_review['byte_mismatches']
    assert not full_review['actual_native_calls_or_content_consumption_verified']
    output.write_text(json.dumps({'schema':'byul-native-b-native-scope-linux-direct/1','origin':'EXAMPLE','version':version,
        'actual_engine_or_GPU_called':False,'review':review,'explicit_selection_review':full_review,'approval_file':approval,
        'automatic_approval_from_observed_paths':False},sort_keys=True),encoding='utf-8')


if __name__=='__main__':run(sys.argv[1],Path(sys.argv[2]))
