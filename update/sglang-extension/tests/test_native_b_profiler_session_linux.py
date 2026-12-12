"""Own CPython3.12 callback ABI/weak-context test; no real engine/backend."""
import base64
import contextvars
import enum
import gc
import hashlib
import importlib.machinery
import json
from pathlib import Path
import sys
import tempfile
import time
import types
import weakref


def sha(raw):return hashlib.sha256(raw).hexdigest()


def run(input_path,output):
    incoming=json.loads(Path(input_path).read_text());receipt=incoming['receipt'];profile=incoming['fixture_profile']
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-profiler-session-'));assets={k:base64.b64decode(v,validate=True) for k,v in incoming['assets'].items()}
    for name,raw in assets.items():
        assert sha(raw)==receipt['assets'][name]['sha256'];(root/name).write_bytes(raw)
    def module(name,filename):
        raw=assets[filename];value=types.ModuleType(name);value.__file__=str(root/filename)
        exec(compile(raw,value.__file__,'exec',dont_inherit=True,optimize=0),vars(value));return value
    base=module('_EXAMPLE_owned_base','guard_lifecycle_base.py');sensor=module('_EXAMPLE_session_overlay','guard_profiler_session_sensor.py')
    assert sensor._read_legacy(root/'guard_lifecycle_sensor.py')==assets['guard_lifecycle_sensor.py']
    sensor.LEGACY_SOURCE=assets['guard_lifecycle_sensor.py'];legacy=sensor.legacy_namespace()
    # Immutable helper source is actually checked by legacy.configure.
    assert sha(assets['guard_lifecycle_base.py'])==legacy.BASE_SHA256
    rows=[];base.Observer.emit=lambda self,event,payload:rows.append((event,payload,time.monotonic_ns()))
    sensor.configure(base,profile);observer=base.Observer({'session':receipt['session']},'b'*64)
    name='sglang.srt.managers.scheduler_components.profiler_manager';source=base64.b64decode(incoming['fixture_source'],validate=True)
    assert sha(source)==profile['sources'][name.replace('.','/')+'.py']['sha256']
    path=root/'EXAMPLE-profiler.py';path.write_bytes(source);saved=[];value=types.ModuleType(name);value.SAVED=saved;value.copy_context=contextvars.copy_context
    base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(value)
    assert any(event=='MODULE' and payload['verified'] for event,payload,_ in rows)
    class Kind(enum.Enum):START_PROFILE=1
    class Request:pass
    request=Request();request.profile_id='guard-'+receipt['session']+'-first';request.output_dir='/guard-profiler-traces/'+receipt['session'];request.req_type=Kind.START_PROFILE
    owner=value.SchedulerProfilerManager();owner_ref=weakref.ref(owner);request_ref=weakref.ref(request)
    assert owner._profile(request) is owner
    foreign=lambda *args:None;previous=sys.getprofile()
    try:
        sys.setprofile(foreign);assert owner._stop_profile() is owner;assert sys.getprofile() is foreign
    finally:sys.setprofile(previous)
    failure=RuntimeError('EXAMPLE-private-native-error')
    try:owner._stop_profile(failure)
    except RuntimeError as caught:assert caught is failure
    else:raise AssertionError('ORIGINAL_EXCEPTION_NOT_PRESERVED')
    del failure,owner,request;gc.collect()
    assert owner_ref() is None and request_ref() is None and sensor._SESSION.get() is None
    assert saved and all(context.get(sensor._SESSION) is not None for context in saved)
    events=[payload for event,payload,_ in rows if event=='SG_PROFILER'];assert events
    assert any(p['session_identity']['owner_profile_id_sha256'] for p in events)
    assert not any(name.startswith(('torch','sglang')) for name in sys.modules)
    raw=json.dumps(events,sort_keys=True).encode();assert b'EXAMPLE-private-native-error' not in raw and b'/guard-profiler-traces/' not in raw
    output.write_text(json.dumps({'schema':'byul-native-b-profiler-session-linux-direct/1','version':receipt['version'],
        'origin':'EXAMPLE','fixture_directory':str(root),'actual_SGLang_or_backend_imported':False,
        'copied_context_did_not_retain_actors':True,'foreign_profile_callback_preserved':True,'original_exception_identity_preserved':True,
        'profiler_events':events,'fixture_source_sha256':sha(source),'sensor_sha256':sha(assets['guard_profiler_session_sensor.py']),
        'GPU_execution':False,'whole_check_verified':False},sort_keys=True),encoding='utf-8')


if __name__=='__main__':run(sys.argv[1],Path(sys.argv[2]))
