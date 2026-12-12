"""Stdlib-only read-only process/bootstrap probe; no engine/Guard dependency."""
import json
import hashlib
from copy import deepcopy
import multiprocessing
import sys
import time
import types

PROBE_SHA256='004c92aab78fd5ef0e7b6bc88f134454aa6fd255b79144d705a4218ea57a3c4b'


def _probe_class(module, source_reader):
    """Only the fresh private exact B45 class, before invoking its code."""
    if type(module) is not types.ModuleType:raise ValueError('SGLANG_PLUGIN_ACTOR_PROBE_UNVERIFIED')
    scope=vars(module);filename=scope.get('__file__');klass=scope.get('ParserSupportProbe')
    if (type(filename) is not str or type(scope.get('__name__')) is not str
            or not scope['__name__'].startswith('_guard_sglang_') or type(klass) is not type
            or klass.__mro__!=(klass,object) or '__new__' in vars(klass)):
        raise ValueError('SGLANG_PLUGIN_ACTOR_PROBE_UNVERIFIED')
    raw=source_reader(filename,PROBE_SHA256)
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=PROBE_SHA256:
        raise ValueError('SGLANG_PLUGIN_ACTOR_PROBE_UNVERIFIED')
    tree=compile(raw,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    work=[tree];selected=[];count=0
    while work:
        code=work.pop();count+=1
        if count>16384:raise ValueError('SGLANG_PLUGIN_ACTOR_PROBE_UNVERIFIED')
        if code.co_qualname=='ParserSupportProbe':selected.append(code)
        work.extend(value for value in code.co_consts if type(value) is types.CodeType)
    if len(selected)!=1:raise ValueError('SGLANG_PLUGIN_ACTOR_PROBE_UNVERIFIED')
    expected={code.co_name:code for code in selected[0].co_consts if type(code) is types.CodeType}
    actual={name:value for name,value in vars(klass).items() if type(value) is types.FunctionType}
    if set(actual)!=set(expected):raise ValueError('SGLANG_PLUGIN_ACTOR_PROBE_UNVERIFIED')
    if any(function.__globals__ is not scope or function.__code__!=expected[name]
           or function.__code__.co_filename!=filename for name,function in actual.items()):
        raise ValueError('SGLANG_PLUGIN_ACTOR_PROBE_UNVERIFIED')
    return klass


def create_current_actor_probe(module,loader_base,config,*,context_reader,source_reader,on_record,before_vendor):
    """Return a delegate only AFTER Main's protected pre-vendor barrier.

    before_vendor is a Main code capability, not serialized approval. It owns
    hold/release and independent actor-before capture. Its exception propagates
    unchanged; on_record's deliberately passive error handling cannot release
    a selected bootstrap. No vendor import, finder mutation or process control
    is performed here. Main attaches the returned delegate before vendor exec.
    """
    if not all(callable(value) for value in (context_reader,source_reader,on_record,before_vendor)):
        raise ValueError('SGLANG_PLUGIN_ACTOR_CAPABILITIES_REQUIRED')
    if type(loader_base) is not types.ModuleType or type(vars(loader_base).get('code_digest')) is not types.FunctionType:
        raise ValueError('SGLANG_PLUGIN_ACTOR_LOADER_REQUIRED')
    if any(name in sys.modules for name in ('sglang.srt.server_args','sglang.srt.plugins')):
        raise ValueError('SGLANG_PLUGIN_ACTOR_PREIMPORT_REQUIRED')
    klass=_probe_class(module,source_reader)
    probe=klass(config,code_digest=loader_base.code_digest,context_reader=context_reader,
        source_reader=source_reader,on_record=on_record,on_snapshot=None,on_prepare_return=None)
    probe.shared_delegate(loader_base) # exact private loader validation, no Finder
    if probe.callback_errors or not probe.active():raise ValueError('SGLANG_PLUGIN_ACTOR_START_NOT_PRESERVED')
    before={'schema':'guard-sglang-plugin-actor-pre-vendor/1','context':deepcopy(probe.context),
        'config_sha256':hashlib.sha256(module.canonical(config)).hexdigest(),'started_ns':time.monotonic_ns(),
        'source_sha256':PROBE_SHA256,'execution_authorized':False,'worker_role_verified':False}
    # Intentionally outside observer error-catching. No JSON return value is
    # treated as authorization; Main must itself enforce its approved boundary.
    if before_vendor(deepcopy(before)) is not None:
        raise ValueError('SGLANG_PLUGIN_ACTOR_BARRIER_RETURN_UNVERIFIED')
    if (context_reader()!=probe.context or probe.callback_errors or not probe.active()
            or _probe_class(module,source_reader) is not klass):
        raise ValueError('SGLANG_PLUGIN_ACTOR_AFTER_BARRIER_UNVERIFIED')
    if any(name in sys.modules for name in ('sglang.srt.server_args','sglang.srt.plugins')):
        raise ValueError('SGLANG_PLUGIN_ACTOR_PREIMPORT_REQUIRED')
    delegate=probe.shared_delegate(loader_base)
    return probe,delegate,{**before,'finished_ns':time.monotonic_ns(),'protected_barrier_returned':True,
        'independent_actor_before_verified':False,'vendor_code_executed':False,'delegate_attached':False,
        'source_actor_transport_verified':False,'whole_check_verified':False}


def snapshot():
    # allow_none avoids selecting/initializing a default start method.
    method = multiprocessing.get_start_method(allow_none=True)
    known = method is None or method in ('spawn','fork','forkserver')
    return {'schema':'guard-sglang-plugin-actor-bootstrap-support/1','start_method':method if known else 'unknown',
        'python_implementation':sys.implementation.name,'python_version':list(sys.version_info[:3]),
        'supported_current_runtime_candidate':bool(known and sys.implementation.name=='cpython' and sys.version_info[:2]==(3,12)),
        'fresh_process_observer_required':True,'fork_inheritance_covers_worker':False,
        'actual_source_actor_or_sink_verified':False}


if __name__ == '__main__':
    print(json.dumps(snapshot(), sort_keys=True, separators=(',',':')))
