"""Owned actual files/RECORDs -> combined plan -> unchanged reader/consumer."""
import base64
import csv
import io
import json
import os
from pathlib import Path
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
from guard_sglang.native_b import record_set,native_scope,artifacts,artifact_observation as reader
from guard_sglang.native_b import installation_observation,process_observation


def run(version,output):
    with tempfile.TemporaryDirectory(prefix='owned-native-b35-') as temp:
        root=Path(temp);site=root/'site-packages';site.mkdir()
        shared=site/'shared.py';shared.write_bytes(b'EXAMPLE_NEVER_IMPORTED=True\n')
        records=[]
        for name in ('one','two'):
            selected=site/(name+'.py');selected.write_bytes(b'EXAMPLE_NEVER_IMPORTED=True\n')
            metadata=site/(name+'.dist-info');metadata.mkdir();record=metadata/'RECORD'
            stream=io.StringIO(newline='');csv_writer=csv.writer(stream,lineterminator='\n')
            rows=[]
            for path in (selected,shared):
                raw=path.read_bytes();rows.append([path.name,'sha256='+base64.urlsafe_b64encode(bytes.fromhex(reader.sha(raw))).decode().rstrip('='),str(len(raw))])
            rows.append([name+'.dist-info/RECORD','','']);csv_writer.writerows(rows)
            raw=stream.getvalue().encode();record.write_bytes(raw)
            records.append({'package_ref_sha256':reader.sha(name.encode()),'record_raw':raw,'config':{
                'schema':'guard-sglang-record-selection-input/1','version':version,'image_proof_sha256':'e'*64,
                'root_id':'owned','root_path':str(root),'installation_relative':'site-packages',
                'record_relative':'site-packages/'+name+'.dist-info/RECORD','approved_record_sha256':reader.sha(raw),
                'selected_relatives':[r[0] for r in rows],'role_overrides':{}}})
        preparation=record_set.prepare_record_set(records)
        assert preparation['selected_declarations']==6 and preparation['distinct_selected_files']==5
        probe={'schema':'guard-sglang-selected-artifact-input/1','version':version,'environment_sha256':'a'*64,
            'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'image_proof_sha256':'e'*64,
            'input_kind':'EXAMPLE','expected_context':process_observation.inspect_process(os.getpid())['context'],
            'expected_mount_namespace':os.stat('/proc/self/ns/mnt').st_ino,'roots':{'owned':str(root)},
            'total_file_bytes':4096,'artifacts':[preparation['approved_selection']['artifacts'][0]]}
        installation=Path(installation_observation.__file__).read_bytes();process=Path(process_observation.__file__).read_bytes()
        def collect(config):
            packet=reader.collect_artifacts(config,installation_source=installation,process_source=process)
            return {'source_before_sha256':artifacts.SOURCE_SHA256,'source_after_sha256':artifacts.SOURCE_SHA256,
                'installation_source_before_sha256':reader.INSTALLATION_SHA256,'installation_source_after_sha256':reader.INSTALLATION_SHA256,
                'process_source_before_sha256':installation_observation.PROCESS_SHA256,'process_source_after_sha256':installation_observation.PROCESS_SHA256,
                'stdin_sha256':reader.sha(artifacts.canonical(config)),'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
                'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
        envelope=collect(probe)
        plan=native_scope.prepare_native_scope(envelope,probe_config=probe,approved_raw=preparation['approved_selection_utf8'].encode(),
            approved_sha256=preparation['approved_selection_sha256'],batch_total_file_bytes=4096,collection_scope='approved_selection')
        collections=[{'config':config,'envelope':collect(config)} for config in plan['planned_configs']]
        result=record_set.review_record_set(records,probe_envelope=envelope,probe_config=probe,batch_total_file_bytes=4096,collections=collections)
        assert result['declared_selected_file_comparison_complete'] and result['selected_actual_bytes_and_sizes_match_record']
        assert result['distinct_selected_file_observation_count']==5
        distinct={r['selected_path_sha256']:r for r in result['file_observations']}
        assert sum(len(r['independent_record_declarations']) for r in distinct.values())==6
        assert not result['whole_scope_complete'] and not result['actual_deployment_approval_verified']
        Path(output).write_text(json.dumps({'schema':'byul-native-b35-actual-file-direct/1','version':version,
            'data_origin':'EXAMPLE','python':sys.version.split()[0],'distinct_selected_files':5,
            'actual_file_read_observations':len(result['file_observations']),'independent_declarations':6,
            'packages_imported':False,'engine_or_GPU':False,'result':result},sort_keys=True),encoding='utf8')
        print(json.dumps({'version':version,'actual_files':5,'independent_declarations':6,'EXAMPLE_only':True}))


if __name__=='__main__':run(sys.argv[1],sys.argv[2])
