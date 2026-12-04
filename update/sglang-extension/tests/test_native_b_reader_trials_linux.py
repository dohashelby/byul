"""Real owned Linux support probe; missing native dependency stays missing."""
from pathlib import Path
import importlib.util
import json
import os
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from guard_sglang.native_b import reader_trials as reader,reader_trial_analysis as host,process_observation


def run(version,output):
    assert importlib.util.find_spec('safetensors') is None # Owned stdlib venv, no installation or substitute.
    c=reader.prepare_trial_input(version=version,session='2'*32,environment_ref={'id':'ENV-EXAMPLE','kind':'ENV','revision':1,'sha256':'a'*64},
        target_sha256='b'*64,binding_sha256='c'*64,attempt_sha256='d'*64,extension_sha256='e'*64,
        package_version='0.5.3',supply_allowed_readers=[reader.READER],input_kind='EXAMPLE')
    context=process_observation.inspect_process(os.getpid())['context']
    packet=reader.run_header_trials(c,None,actual_package_version='0.5.3',context_reader=lambda:context)
    assert packet['gap']=='NATIVE_MODULE_UNAVAILABLE' and not packet['cases'] and packet['context_before'] is None
    envelope={'source_before_sha256':host.SOURCE_SHA256,'source_after_sha256':host.SOURCE_SHA256,
        'stdin_sha256':reader._sha(host.canonical(c)),'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'observer_before':context,'observer_after':context,'same_observer_executable_before_after':True,'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    projected=host.project_header_trial(envelope,config=c)
    assert not projected['collection_usable'] and not projected['native_header_controls_observed']
    output.write_text(json.dumps({'schema':'byul-native-b-reader-trial-support-direct/1','origin':'EXAMPLE','actual_native_parser_called':False,
        'input':c,'candidate':projected,'source_sha256':host.SOURCE_SHA256},sort_keys=True),encoding='utf-8')


if __name__=='__main__':run(sys.argv[1],Path(sys.argv[2]))
