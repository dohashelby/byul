"""Actual mapped stdlib extension subset, never Safetensors/GPU evidence."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def main():
    source=Path(__file__).resolve().parents[1]/'src/guard_sglang/native_b/sensor.py'
    spec=importlib.util.spec_from_file_location('_owned_extension_metadata_subset',source)
    sensor=importlib.util.module_from_spec(spec);spec.loader.exec_module(sensor)
    class Observer:
        def digest(self,domain,raw):return hashlib.sha256(domain.encode()+raw).hexdigest()
    module=sys.modules['_json'];reader=vars(module)['make_scanner']
    prior=sys.getprofile()
    observed=sensor.sglang_reuse_b_loaded_reader_extension(Observer(),reader,module_name='_json',export_name='make_scanner')
    assert observed['status']=='mapped_extension_observed',observed['status']
    assert observed['reader_type_export_matches'] and observed['mapped_executable_segments']>0
    assert observed['read_bytes']==observed['file_identity'][5]>0
    assert len(observed['file_sha256'])==len(observed['file_path_hmac_sha256'])==64
    assert observed['native_dependency_source_verified'] is observed['file_content_consumed_verified'] is observed['gpu_completion_verified'] is False
    assert sys.getprofile() is prior
    report={'schema':'guard-native-b-loaded-extension-direct/1','example_only':True,
        'runtime':sys.version.split()[0],'module_tested':'_json','actual_mapped_extension_metadata':observed,
        'sensor_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
        'safetensors_implementation_tested':False,'engine_started':False,'gpu_execution':False}
    output=Path(sys.argv[1]);output.open('x',encoding='utf-8').write(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':observed['status'],'mapped_segments':observed['mapped_executable_segments'],
        'read_bytes':observed['read_bytes'],'generic_stdlib_subset_only':True,'output':str(output)}))


if __name__=='__main__':main()
