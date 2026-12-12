"""Stdlib-only actual callback/probe wire on own EXAMPLE modules and files."""
import base64
import hashlib
import importlib.machinery
import json
import os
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
    incoming=json.loads(Path(input_path).read_text());receipt=incoming['receipt'];profile=incoming['profile']
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-renderer-wire-'));source=Path(sensor.__file__).parent
    def module(name,raw,filename):
        path=root/filename;path.write_bytes(raw)
        value=types.ModuleType(name);value.__file__=str(path)
        exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(value));return value
    helper_path=Path(__file__).resolve().parents[2]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base_raw=helper_path.read_bytes();assert sha(base_raw)=='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
    base=module('_EXAMPLE_private_base',base_raw,'guard_lifecycle_base.py')
    helper=module('_EXAMPLE_private_helper',(source/'assets/sglang_request_identity_sensor.py.txt').read_bytes(),'guard_request_identity_sensor.py')
    probe_raw=(source/'renderer_provenance.py').read_bytes();assert sha(probe_raw)==sensor.RENDERER_PROBE_SHA256
    probe=module('_EXAMPLE_private_renderer_probe',probe_raw,'guard_renderer_provenance.py')
    renderer_raw=b"class PreTrainedTokenizerBase:\n    def apply_chat_template(self,value):return 'EXAMPLE-rendered'\n"
    renderer=module('transformers.tokenization_utils_base',renderer_raw,'tokenization_utils_base.py')
    assert 'transformers.tokenization_utils_base' not in sys.modules
    # A fresh, dedicated test process owns this fixture entry; no installed
    # library or existing module is replaced. Never treated as Transformers.
    sys.modules[renderer.__name__]=renderer
    private=canonical({'schema':'guard-lifecycle-request-key/1','session':receipt['session'],'key_hex':'0'*64})
    assert sha(private)==receipt['private_files']['supconsumption-supply-key.json']['sha256']
    sensor.configure(base,profile,private,helper,'supconsumption',renderer_probe_module=probe,
        expected_renderer_probe_sha256=sensor.RENDERER_PROBE_SHA256,expected_renderer_source_sha256=sha(renderer_raw))
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[]
    observer.emit=lambda e,p:events.append((e,p,time.monotonic_ns()))
    name='sglang.srt.entrypoints.openai.serving_chat'
    raw=b'class OpenAIServingChat:\n    def _render_and_encode_chat_template(self,value):return self.tokenizer_manager.tokenizer.apply_chat_template(value)\n'
    path=root/'serving_chat.py';path.write_bytes(raw);base.SOURCE_SHA[name]=sha(raw)
    profile['sources'][name.replace('.','/')+'.py']['sha256']=sha(raw)
    serving=types.ModuleType(name)
    base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(serving)
    tokenizer=renderer.PreTrainedTokenizerBase();tokenizer.chat_template='EXAMPLE-template'
    manager=types.SimpleNamespace(tokenizer=tokenizer);owner=serving.OpenAIServingChat();owner.tokenizer_manager=manager
    previous=sys.getprofile()
    assert owner._render_and_encode_chat_template('EXAMPLE')=='EXAMPLE-rendered' and sys.getprofile() is previous
    foreign=lambda *args:None
    try:
        sys.setprofile(foreign)
        assert owner._render_and_encode_chat_template('EXAMPLE')=='EXAMPLE-rendered'
        assert sys.getprofile() is foreign
    finally:sys.setprofile(previous)
    context=base._context()
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['supconsumption-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':context,'producer_authenticated':False,
        'supply_slot':'supconsumption','key_sha256':sha(private),'catalog_sha256':sensor.CATALOG_SHA256}
    wire=b'';previous_hash='0'*64
    frames=[('START',header,events[0][2]-1),*events,('END',{'reason':'SEALED'},time.monotonic_ns())]
    for seq,(event,payload,stamp) in enumerate(frames):
        line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous_hash})+b'\n'
        wire+=line;previous_hash=sha(line)
    result={'schema':'byul-native-b-renderer-wire-direct/1','receipt':receipt,'fixture_profile':profile,
        'wire_b64':base64.b64encode(wire).decode(),'wire_sha256':sha(wire),'renderer_source_sha256':sha(renderer_raw),
        'actual_Transformers_or_engine_or_GPU_executed':False,'normal_original_return_and_foreign_callback_preserved':True,
        'fixture_directory':str(root)}
    Path(output).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('schema','wire_sha256','actual_Transformers_or_engine_or_GPU_executed','normal_original_return_and_foreign_callback_preserved')}))

if __name__=='__main__':main(sys.argv[1],sys.argv[2])
