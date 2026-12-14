"""Actual protected POSIX own file reads; no engine/tokenizer/template render."""
import ast
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import types


def run(output):
    update=Path(__file__).resolve().parents[2];native=update/'sglang-extension/src/guard_sglang/native_b'
    folder=Path(tempfile.mkdtemp(prefix='owned-native-b-model-inputs-'))
    config={'architectures':['Qwen2_5_VLForConditionalGeneration'],'private':'EXAMPLE-not-returned'}
    (folder/'config.json').write_text(json.dumps(config))
    for name in ('chat_template.json','tokenizer_config.json'):
        (folder/name).write_text(json.dumps({'chat_template':'EXAMPLE normal text only','private':'EXAMPLE-not-returned'}))
    raw=(native/'assets/sglang_supply_input_snapshot_v1.py.txt').read_bytes()
    assert hashlib.sha256(raw).hexdigest()=='fdfd04337088868544bc2cc5b9ecf7d070b4b574b313093b64f26a72b8051b39'
    namespace={**globals(),'ARCH':'Qwen2_5_VLForConditionalGeneration'}
    def opened(path,*args,**kwargs):return os.open(str(folder) if path=='/models' else path,*args,**kwargs)
    def statted(path,*args,**kwargs):return os.stat(str(folder) if path=='/models' else path,*args,**kwargs)
    namespace['os']=types.SimpleNamespace(**{**vars(os),'open':opened,'stat':statted})
    functions=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name in {'digest','stamp','unique','config'}]
    exec(compile(ast.Module(body=functions,type_ignores=[]),'exact-model-config-reader','exec'),namespace)
    observed=namespace['config']();assert observed['sha256']==hashlib.sha256((folder/'config.json').read_bytes()).hexdigest()
    assert observed['expected_architecture'] and not observed['auto_map_present']
    template=(native/'assets/sglang_model_template_inventory_v1.py.txt').read_bytes()
    assert hashlib.sha256(template).hexdigest()=='4c380de2f6db884b829bffd6afa9615b3f33b3c4321f08301f969a71817b6c7e'
    original={'__name__':'_EXAMPLE_own_model_templates'};exec(compile(template,'exact-model-template-reader','exec'),original)
    inventory=original['inventory'](str(folder))
    tokenizer_reader=(native/'assets/sglang_tokenizer_supply_inventory_v1.py.txt').read_bytes()
    assert hashlib.sha256(tokenizer_reader).hexdigest()=='24199ec5f3866ac9957614fa6977d7dd0ec8d2ca274c71e01e2fcbe6dfbd6af5'
    tokens={'__name__':'_EXAMPLE_own_tokenizer_supply'};exec(compile(tokenizer_reader,'exact-tokenizer-supply-reader','exec'),tokens)
    partial=tokens['inventory'](str(folder))
    assert partial['required_group_present'] is False and partial['tokenizer_config_parseable']
    assert partial['files']['tokenizer.json']=={'kind':'missing'}
    (folder/'tokenizer.json').write_text(json.dumps({'model':{'type':'BPE'},'private':'EXAMPLE-not-returned'}))
    (folder/'special_tokens_map.json').write_text(json.dumps({'private':'EXAMPLE-not-returned'}))
    complete=tokens['inventory'](str(folder))
    assert complete['required_group_present'] is True
    assert complete['files']['tokenizer.json']['sha256']==hashlib.sha256((folder/'tokenizer.json').read_bytes()).hexdigest()
    # Exact new production consumer functions, without Guard core dependency.
    host={'deepcopy':deepcopy,'TEMPLATE_FILES':{'chat_template.json','tokenizer_config.json'},
        'TOKENIZER_FILES':('tokenizer_config.json','tokenizer.json','special_tokens_map.json','vocab.json',
            'merges.txt','tokenizer.model','added_tokens.json'),
        'TOKENIZER_LIMITS':{'tokenizer_config.json':64*1024,'special_tokens_map.json':64*1024,'added_tokens.json':64*1024,
            'vocab.json':8*1024*1024,'merges.txt':8*1024*1024,'tokenizer.json':16*1024*1024,'tokenizer.model':16*1024*1024},
        'TOKENIZER_SCHEMA':'guard-sglang-tokenizer-supply-inventory/1',
        '_hash':lambda v:type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None,
        'CONFIG':{'bytes':1373,'sha256':'7ed3eed5be6924cc800e8a5e53fc405c1aab1aaf36bad65c33403b36c56827f5'}}
    nodes=[n for n in ast.parse((native/'model_inputs.py').read_bytes()).body if isinstance(n,ast.FunctionDef) and n.name in {'_config','_templates'}]
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'exact-model-input-consumers','exec'),host)
    cfg=host['_config']({'schema':'guard-sglang-supply-input-snapshot/1','value':observed})
    declared={n:{k:v[k] for k in ('bytes','sha256')} for n,v in inventory['files'].items()}
    templates=host['_templates'](inventory,declared,{})
    assert not cfg['approved_config_bytes_match'] # Actual own fixture is not the fixed model config.
    assert templates['approved_file_bytes_match'] and templates['template_text_digests_equal']
    assert 'EXAMPLE-not-returned' not in repr((cfg,templates,partial,complete))
    report={'schema':'byul-native-b-actual-model-file-direct/1','runtime':sys.version.split()[0],
        'config_reader_sha256':hashlib.sha256(raw).hexdigest(),'template_reader_sha256':hashlib.sha256(template).hexdigest(),
        'tokenizer_reader_sha256':hashlib.sha256(tokenizer_reader).hexdigest(),
        'consumer_sha256':hashlib.sha256((native/'model_inputs.py').read_bytes()).hexdigest(),
        'own_actual_file_digest_and_descriptor_gates':True,'template_file_count':len(templates['files']),
        'tokenizer_partial_required_group_present':partial['required_group_present'],
        'tokenizer_complete_required_group_present':complete['required_group_present'],
        'own_config_not_relabelled_as_fixed_model':True,'original_fixture_folder':str(folder),
        'actual_model_worker_or_renderer_verified':False,'new_engine_or_GPU_execution':False}
    Path(output).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':run(sys.argv[1])
