"""Actual CPython local monitoring on owned pure-Python loader fixtures."""
import base64
import hashlib
import importlib.machinery
import json
from pathlib import Path
import sys
import tempfile
import time
import types

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from guard_sglang.native_b import sensor
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()


def main(input_path,output):
    incoming=json.loads(Path(input_path).read_text());receipt=incoming['receipt'];profile=incoming['profile'];mode=incoming.get('mode','normal')
    assert mode in ('normal','shared-result','no-parent-consumer','many','tool-occupied')
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-parent-result-'));source=Path(sensor.__file__).parent
    def module(name,raw,filename):
        path=root/filename;path.write_bytes(raw);value=types.ModuleType(name);value.__file__=str(path)
        exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(value));return value
    helper_path=Path(__file__).resolve().parents[2]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    raw=helper_path.read_bytes();assert sha(raw)=='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
    base=module('_EXAMPLE_private_base',raw,'guard_lifecycle_base.py')
    helper=module('_EXAMPLE_private_helper',(source/'assets/sglang_request_identity_sensor.py.txt').read_bytes(),'guard_request_identity_sensor.py')
    dispatch=module('_EXAMPLE_private_dispatch',(source/'assets/sglang_profiler_sensor.py.txt').read_bytes(),'guard_reuse_b_dispatch.py')
    private=canonical({'schema':'guard-lifecycle-request-key/1','session':receipt['session'],'key_hex':'0'*64})
    assert sha(private)==receipt['private_files']['sup12-supply-key.json']['sha256']
    sensor.configure(base,profile,private,helper,'sup12',dispatch_probe=dispatch.sglang_reuse_b_dispatch_probe,
        reader_native_monitor=True,reader_task_result_monitor=True)
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[]
    observer.emit=lambda e,p:events.append((e,p,time.monotonic_ns()))
    # This dedicated process has no engine/native reader imported. Its own
    # fixture alias is never claimed as actual Safetensors installation.
    assert 'safetensors' not in sys.modules
    fake=types.ModuleType('safetensors');fake.safe_open=type('EXAMPLE_safe_open',(),{})
    sys.modules['safetensors']=fake
    def checked(name,raw,**namespace):
        path=root/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=sha(raw);profile['sources'][name.replace('.','/')+'.py']['sha256']=sha(raw)
        value=types.ModuleType(name);vars(value).update(namespace)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(value)
        return value
    raw=b'''import collections
import concurrent.futures
import weakref
WEAK={}
class EXAMPLEValue:pass
def buffered_multi_thread_safetensors_weights_iterator(files,max_workers):
    def _load_file(path):
        result=EXAMPLEValue()
        WEAK[path]=weakref.ref(result)
        return {'EXAMPLE':result}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        pending=collections.deque((path,executor.submit(_load_file,path)) for path in files)
        concurrent.futures.wait([future for _,future in pending])
        executor.shutdown(wait=True)
        while pending:
            path,future=pending.popleft()
            state_dict=future.result()
            del future
            for key in sorted(state_dict.keys()):
                yield key,state_dict[key]
            del state_dict
            if path in WEAK:assert WEAK[path]() is None
'''
    if mode=='shared-result':
        raw=raw.replace(b'def buffered_multi_thread',b'SHARED={}\ndef buffered_multi_thread').replace(
            b"        result=EXAMPLEValue()\n        WEAK[path]=weakref.ref(result)\n        return {'EXAMPLE':result}",b'        return SHARED')
    if mode=='no-parent-consumer':raw=raw.replace(b'            for key in sorted(state_dict.keys()):\n                yield key,state_dict[key]\n',b'            yield state_dict\n')
    weights=checked(sensor.WEIGHTS,raw,safetensors=fake)
    runner_raw=b'''class ModelRunner:
    def load_model(self):
        for item in ITERATOR(['EXAMPLE-a','EXAMPLE-b'],2):del item
'''
    if mode=='many':runner_raw=runner_raw.replace(b"['EXAMPLE-a','EXAMPLE-b']",b"['EXAMPLE-'+str(i) for i in range(70)]")
    runner=checked(sensor.MODEL_RUNNER,runner_raw,ITERATOR=weights.buffered_multi_thread_safetensors_weights_iterator)
    previous=sys.getprofile();assert sys.monitoring.get_tool(3) is None
    if mode=='tool-occupied':sys.monitoring.use_tool_id(3,'EXAMPLE_foreign')
    assert runner.ModelRunner().load_model() is None
    assert sys.getprofile() is previous
    if mode=='tool-occupied':
        assert sys.monitoring.get_tool(3)=='EXAMPLE_foreign';sys.monitoring.free_tool_id(3)
    assert sys.monitoring.get_tool(3) is None
    parents=[p for e,p,_ in events if e=='SG_SUPPLY_READER_PARENT_RESULT']
    scope=next(p for e,p,_ in events if e=='SG_SUPPLY_READER_SCOPE' and p['phase']=='RETURN')
    group=scope['native_reader_monitor']['parent_results']
    if mode=='normal':assert len(parents)==2 and group['coverage_complete'],(len(parents),group)
    elif mode=='many':assert len(parents)==64 and group['omitted_calls']+group['unmatched_calls']==6 and not group['coverage_complete'],group
    elif mode=='shared-result':assert not parents and group['ambiguous_calls']==2 and not group['coverage_complete'],group
    elif mode=='no-parent-consumer':assert not parents and group['observed_calls']==0 and not group['coverage_complete'],group
    else:assert not parents and not group['coverage_complete'] and 'tool_occupied' in scope['native_reader_monitor']['gaps']
    assert scope['native_reader_monitor']['accounting']['counts_complete']==(mode!='tool-occupied')
    assert scope['native_reader_monitor']['accounting']['total_calls']==0 # No native parser in this fixture.
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['sup12-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':base._context(),'producer_authenticated':False,
        'supply_slot':'sup12','key_sha256':sha(private),'catalog_sha256':sensor.CATALOG_SHA256}
    wire=b'';previous_hash='0'*64
    for seq,(event,payload,stamp) in enumerate([('START',header,events[0][2]-1),*events,('END',{'reason':'SEALED'},time.monotonic_ns())]):
        line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous_hash})+b'\n'
        wire+=line;previous_hash=sha(line)
    result={'schema':'byul-native-b-parent-result-linux-direct/1','mode':mode,'receipt':receipt,'fixture_profile':profile,
        'wire_b64':base64.b64encode(wire).decode(),'wire_sha256':sha(wire),'actual_parent_result_object_observations':len(parents),
        'native_parser_SGLang_or_GPU_executed':False,'result_values_collected':False,'profile_and_tool_restored':True,
        'owned_values_release_after_original_del_preserved':True,
        'fixture_directory':str(root)}
    Path(output).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('schema','wire_sha256','actual_parent_result_object_observations','native_parser_SGLang_or_GPU_executed','profile_and_tool_restored')}))

if __name__=='__main__':main(sys.argv[1],sys.argv[2])
