"""Real owned CPU file reads: pinned RECORD -> plan -> collector -> comparison."""
from pathlib import Path
import base64
import csv
import io
import json
import os
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
from guard_sglang.native_b import record_selection as selection,native_scope,artifacts,artifact_observation as reader,installation_observation,process_observation


def run(version,output):
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-record-'));site=root/'site-packages';site.mkdir()
    source=site/'source.py';source.write_bytes(b'EXAMPLE_NEVER_IMPORTED=True\n')
    metadata=site/'pkg.dist-info';metadata.mkdir();record=metadata/'RECORD'
    stream=io.StringIO(newline='');writer=csv.writer(stream,lineterminator='\n')
    writer.writerows([['source.py','sha256='+base64.urlsafe_b64encode(bytes.fromhex(reader.sha(source.read_bytes()))).decode().rstrip('='),str(source.stat().st_size)],['pkg.dist-info/RECORD','','']])
    raw=stream.getvalue().encode();record.write_bytes(raw)
    config={'schema':'guard-sglang-record-selection-input/1','version':version,'image_proof_sha256':'e'*64,
        'root_id':'owned','root_path':str(root),'installation_relative':'site-packages',
        'record_relative':'site-packages/pkg.dist-info/RECORD','approved_record_sha256':reader.sha(raw),
        'selected_relatives':['source.py','pkg.dist-info/RECORD'],'role_overrides':{}}
    declaration=selection.prepare_record_selection(config,raw)
    probe={'schema':'guard-sglang-selected-artifact-input/1','version':version,'environment_sha256':'a'*64,
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'image_proof_sha256':'e'*64,
        'input_kind':'EXAMPLE','expected_context':process_observation.inspect_process(os.getpid())['context'],
        'expected_mount_namespace':os.stat('/proc/self/ns/mnt').st_ino,'roots':{'owned':str(root)},
        'total_file_bytes':4096,'artifacts':[declaration['artifacts'][0]]}
    installation=Path(installation_observation.__file__).read_bytes();process=Path(process_observation.__file__).read_bytes()
    def collect(c):
        packet=reader.collect_artifacts(c,installation_source=installation,process_source=process)
        return {'source_before_sha256':artifacts.SOURCE_SHA256,'source_after_sha256':artifacts.SOURCE_SHA256,
            'installation_source_before_sha256':reader.INSTALLATION_SHA256,'installation_source_after_sha256':reader.INSTALLATION_SHA256,
            'process_source_before_sha256':installation_observation.PROCESS_SHA256,'process_source_after_sha256':installation_observation.PROCESS_SHA256,
            'stdin_sha256':reader.sha(artifacts.canonical(c)),'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
            'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    envelope=collect(probe)
    plan=native_scope.prepare_native_scope(envelope,probe_config=probe,approved_raw=declaration['approved_selection_utf8'].encode('utf-8'),
        approved_sha256=declaration['approved_selection_sha256'],batch_total_file_bytes=4096,collection_scope='approved_selection')
    collections=[{'config':c,'envelope':collect(c)} for c in plan['planned_configs']]
    result=selection.review_record_selection(config,raw,probe_envelope=envelope,probe_config=probe,
        batch_total_file_bytes=4096,collections=collections)
    assert result['declared_selected_file_comparison_complete'] and result['selected_actual_bytes_and_sizes_match_record']
    assert result['distinct_selected_file_observation_count']==2 and not result['byte_or_size_deviations']
    assert result['native_scope_review']['missing']==['native_scope_selection_incomplete']
    assert not result['actual_approved_image_file_bytes_verified'] and not result['whole_scope_complete']
    output.write_text(json.dumps({'schema':'byul-native-b30-record-selection-linux/1','version':version,'data_origin':'EXAMPLE',
        'actual_engine_GPU_or_vendor_image_called':False,'declaration_vs_actual_file_comparison':result},sort_keys=True),encoding='utf8')


if __name__=='__main__':run(sys.argv[1],Path(sys.argv[2]))
