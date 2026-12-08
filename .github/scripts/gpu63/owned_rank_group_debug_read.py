"""Describe only the installed vLLM response logging configuration source."""
import ast
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import sys


FLAG = 'VLLM_DEBUG_LOG_API_SERVER_RESPONSE'
distribution = importlib.metadata.distribution('vllm')
root = Path(distribution.locate_file('vllm')).resolve()
if not root.is_dir() or root.name != 'vllm':
    raise ValueError('VLLM_INSTALLED_SOURCE_UNAVAILABLE')


def symbol(node):
    if isinstance(node,ast.Name):
        return node.id
    if isinstance(node,ast.Attribute):
        return symbol(node.value)+'.'+node.attr
    return ''


def selected_gate(node):
    return any((isinstance(part,(ast.Attribute,ast.Name)) and symbol(part).split('.')[-1]==FLAG)
               or (isinstance(part,ast.Constant) and part.value==FLAG) for part in ast.walk(node))


def file_info(path, raw):
    source=ast.parse(raw,filename=str(path))
    flags, gates, functions = [], [], []
    for node in ast.walk(source):
        if isinstance(node,ast.Dict):
            for key,handler in zip(node.keys,node.values):
                if isinstance(key,ast.Constant) and key.value==FLAG:
                    defaults=[call.args[1].value for call in ast.walk(handler)
                              if isinstance(call,ast.Call) and symbol(call.func) in ('os.getenv','os.environ.get')
                              and len(call.args)>1 and isinstance(call.args[0],ast.Constant) and call.args[0].value==FLAG
                              and isinstance(call.args[1],ast.Constant)
                              and call.args[1].value in ('0','1',0,1,False,True,None)]
                    flags.append({'line':key.lineno,'literal_env_defaults':defaults})
        if isinstance(node,ast.If) and selected_gate(node.test):
            registrations=[]
            for child in (part for statement in node.body for part in ast.walk(statement)):
                if not isinstance(child,ast.Call):
                    continue
                name=symbol(child.func)
                if name.endswith(('.add_middleware','.middleware')):
                    registrations.append({'line':child.lineno,'method':name.rsplit('.',1)[1],
                                          'callable_arguments':[n for arg in child.args if (n:=symbol(arg))],
                                          'keyword_callable_arguments':{kw.arg:n for kw in child.keywords if (n:=symbol(kw.value))}})
                elif isinstance(child.func,ast.Call) and symbol(child.func.func).endswith('.middleware'):
                    registrations.append({'line':child.lineno,'method':'middleware',
                                          'callable_arguments':[n for arg in child.args if (n:=symbol(arg))]})
            polarity='positive' if not isinstance(node.test,ast.UnaryOp) else 'negative_or_unary'
            gates.append({'line':node.lineno,'test_is_direct_flag':symbol(node.test).split('.')[-1]==FLAG,
                          'test_polarity':polarity,'registrations':registrations})
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            tags={part.attr for part in ast.walk(node) if isinstance(part,ast.Attribute)}
            if 'body_iterator' in tags or (selected_gate(node) and 'response' in node.name.lower()):
                functions.append({'name':node.name,'line':node.lineno,'reads_body_iterator':'body_iterator' in tags,
                                  'references_flag_directly':selected_gate(node)})
    return {'relative_path':str(path.relative_to(root)),'sha256':hashlib.sha256(raw).hexdigest(),
            'environment_declarations':flags,'conditional_uses':gates,'response_iterator_functions':functions}


argv=Path('/proc/1/cmdline').read_bytes().rstrip(bytes([0])).split(bytes([0]))
expected=json.loads(sys.argv[1])
assert isinstance(expected,list) and expected and all(isinstance(arg,str) for arg in expected)
command_matches=argv[-len(expected):]==[arg.encode() for arg in expected]
scanned,total,findings=0,0,[]
for path in (root/'envs.py',*sorted((root/'entrypoints').rglob('*.py'))):
    if not path.is_file() or not path.resolve().is_relative_to(root):
        continue
    size=path.stat().st_size
    if size>2**21 or total+size>24*1024**2 or scanned>=1800:
        raise ValueError('INSTALLED_SOURCE_SCAN_LIMIT_REACHED')
    raw=path.read_bytes()
    total+=len(raw)
    scanned+=1
    if FLAG.encode() in raw:
        findings.append(file_info(path,raw))
print(json.dumps({'vllm_version':distribution.version,'rendered_original_serving_args_match_live_suffix':command_matches,
                  'live_cmdline_sha256':hashlib.sha256(bytes([0]).join(argv)).hexdigest(),
                  'source_files_read':scanned,'installed_source_matches':findings},ensure_ascii=False))
