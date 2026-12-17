"""Real stdlib IPC under the product engine startup installer; no GPU claim."""
import json
from multiprocessing import shared_memory, get_context
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from uuid import uuid4
from unittest.mock import patch

import pytest

from serving_runtime.audit_plugin.context import WriterOptions, request_context
from serving_runtime.audit_plugin.process_setup import install_aux_collectors
from serving_runtime.audit_plugin.span_writer import AuditSpanWriter


def install(writer, path, **extra):
    env = {"BYUL_AUDIT_RESOURCE_USAGE": "0", "BYUL_AUDIT_MEM_SAMPLE_INTERVAL_S": "0",
           "BYUL_AUDIT_SYS_HOOK": "0", "BYUL_AUDIT_POD_UID": "C-local-pod",
           "BYUL_AUDIT_SHARED_MEMORY": "1", **extra}
    # vLLM is not installed locally: only its unrelated API binding imports are stubbed.
    with patch("serving_runtime.audit_plugin.vllm_hooks.install_request_context_bindings"), patch("serving_runtime.audit_plugin.vllm_hooks.install_make_async_context_propagation"):
        return install_aux_collectors(env, writer, str(path), "vllm")


def module():
    from serving_runtime.audit_plugin import shared_memory as observer
    return observer


def test_disabled_and_missing_pod_fail_before_install(tmp_path):
    original = shared_memory.SharedMemory.__init__
    writer = SimpleNamespace(plugin_sha256="a" * 64)
    install(writer, tmp_path/'disabled.jsonl', BYUL_AUDIT_SHARED_MEMORY="0")
    assert shared_memory.SharedMemory.__init__ is original
    with pytest.raises(ValueError, match="Pod UID"):
        install(writer, tmp_path/'invalid.jsonl', BYUL_AUDIT_POD_UID="")
    assert shared_memory.SharedMemory.__init__ is original


def test_startup_to_real_ipc_lifetime_reclamation_and_identity(tmp_path):
    log=tmp_path/'parent.jsonl'
    writer=AuditSpanWriter(log, options=WriterOptions(engine="vllm", async_write=False, runtime_fail_closed=True))
    install(writer, log)
    observer=writer.shared_memory_observer
    assert module().install_shared_memory_observer(writer,pod_uid="C-local-pod") is observer
    with pytest.raises(RuntimeError,match="another writer"):
        module().install_shared_memory_observer(object(),pod_uid="C-local-pod")
    segment=None
    try:
        rid='b'*32
        with request_context('chatcmpl-byul-cb-'+rid):
            segment=shared_memory.SharedMemory(create=True,size=16)
        name=segment.name
        segment.buf[:5]=b'Cdemo'
        child=get_context('spawn').Process(target=ipc_child,args=(name,str(tmp_path/'child.jsonl')))
        child.start();child.join(10)
        if child.is_alive():child.terminate();child.join();pytest.fail('IPC worker deadline')
        assert child.exitcode==0
        assert bytes(segment.buf[5:7])==b'OK'
        segment.close();segment.unlink();segment=None
        with pytest.raises(FileNotFoundError):shared_memory.SharedMemory(name=name)
        records=[json.loads(line) for p in (log,tmp_path/'child.jsonl') for line in p.read_text().splitlines()]
        records=[r for r in records if r.get('record_kind')=='shared_memory']
        assert {r['operation'] for r in records}=={'create','attach','close','unlink'}
        assert len({r['pid'] for r in records})==2
        assert len({r['resource_sha256'] for r in records})==1
        assert records[0]['gateway_request_id']==rid
        assert all(r['gateway_request_id'] is None for r in records if r['operation']=='attach')
        assert all(r['pod_uid']=='C-local-pod' for r in records)
        encoded=json.dumps(records)
        assert name not in encoded and 'Cdemo' not in encoded
    finally:
        try:
            if segment is not None:
                segment.close()
                try:segment.unlink()
                except FileNotFoundError:pass
        finally:
            module().uninstall_shared_memory_observer(observer);writer.close()


@pytest.mark.parametrize('owned',[True,False])
def test_audit_failure_constructor_cleans_owned_only(tmp_path,owned):
    name='byul_C_'+uuid4().hex[:16]
    owner=None if owned else shared_memory.SharedMemory(name=name,create=True,size=8)
    writer=SimpleNamespace(plugin_sha256='a'*64,engine='vllm',runtime_fail_closed=True,
                           write_event=lambda record:False)
    observer=module().install_shared_memory_observer(writer,pod_uid='C-local-pod')
    try:
        with pytest.raises(OSError,match='rejected'):
            shared_memory.SharedMemory(name=name,create=owned,size=8 if owned else 0)
    finally:module().uninstall_shared_memory_observer(observer)
    try:
        if owned:
            with pytest.raises(FileNotFoundError):shared_memory.SharedMemory(name=name)
        else:
            check=shared_memory.SharedMemory(name=name);check.close()
    finally:
        if owner is not None:owner.close();owner.unlink()


def ipc_child(name, path):
    writer=AuditSpanWriter(path,options=WriterOptions(async_write=False,runtime_fail_closed=True))
    install(writer,path)
    try:
        segment=shared_memory.SharedMemory(name=name)
        assert bytes(segment.buf[:5])==b'Cdemo'
        segment.buf[5:7]=b'OK'
        segment.close()
    finally:
        module().uninstall_shared_memory_observer(writer.shared_memory_observer);writer.close()


def test_batch_failure_and_writer_close_do_not_claim_release(tmp_path):
    from serving_runtime.audit_plugin.sys_audit import active_batch_context
    log=tmp_path/'batch.jsonl'
    writer=AuditSpanWriter(log,options=WriterOptions(async_write=False,runtime_fail_closed=True))
    original=shared_memory.SharedMemory.__init__
    install(writer,log)
    segment=None;view=None
    try:
        with active_batch_context(['byul-cb-'+('1'*32),'byul-cb-'+('2'*32)]):
            segment=shared_memory.SharedMemory(create=True,size=8)
        view=segment.buf[:]
        with pytest.raises(BufferError):segment.close()
        view.release();view=None
        segment.close();segment.unlink();segment=None
        records=[json.loads(line) for line in log.read_text().splitlines()]
        records=[r for r in records if r.get('record_kind')=='shared_memory']
        assert records[0]['scope']=='batch' and len(records[0]['batch_request_ids'])==2
        assert records[0]['gateway_request_id'] is None
        assert [(r['operation'],r['outcome']) for r in records]==[('create','ok'),('close','error'),('close','ok'),('unlink','ok')]
    finally:
        if view is not None:view.release()
        if segment is not None:segment.close();segment.unlink()
        writer.close()
    assert shared_memory.SharedMemory.__init__ is original


def test_inherited_handle_never_claims_child_created_it():
    records=[]
    writer=SimpleNamespace(engine='vllm',plugin_sha256='a'*64,runtime_fail_closed=True,write_event=lambda r:records.append(r))
    observer=module().SharedMemoryObserver(writer,'C-local-pod')
    inherited=SimpleNamespace(name='synthetic-handle',size=16,_byul_shm_owned=True,_byul_shm_creator_pid=os.getpid()+1)
    observer.emit('close',inherited)
    assert records[0]['created_here'] is False
    assert records[0]['creator_pid']!=records[0]['pid']
