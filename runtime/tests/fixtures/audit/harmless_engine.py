"""Local Python process fixture, not a running vLLM/SGLang engine or kernel sensor."""
from contextvars import copy_context
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import pickle
import sys
import threading

from serving_runtime.audit_plugin.plugin import AuditSpanWriter, HookSpec, WriterOptions, install_audit_hooks, request_context
from serving_runtime.audit_plugin.sys_audit import (
    SysAuditCollector, active_batch_context, audited_create_bytes, audited_read_bytes,
    install_sys_audit_hook, uninstall_sys_audit_hook,
)

root, engine, pod, gateway, native = sys.argv[1:]
root=Path(root)
root.mkdir(mode=0o700)
paths={"code":root/"synthetic-code.py", "secret":root/"synthetic-customer.json", "asset":root/"synthetic-model.bin"}
paths["code"].write_bytes(b"# safe synthetic code fixture\n")
secret=b'{"synthetic":true,"customer":"LAB-ONLY"}\n'
paths["secret"].write_bytes(secret)
secret_sha=hashlib.sha256(secret).hexdigest()
private="SYNTHETIC_PICKLE_BODY_NEVER_AUDIT"
payload=pickle.dumps({"number":complex(3,4),"private":private},protocol=4)
log=root/("engine_audit.worker.pid"+str(os.getpid())+".jsonl")

def deserialize():
    assert pickle.loads(payload)["number"]==complex(3,4)

class Worker:
    def work(self):
        print(json.dumps({"phase":"entered"}),flush=True)
        if sys.stdin.readline().strip()!="release":
            raise RuntimeError("local test synchronization incomplete")
        deserialize()
        assert audited_read_bytes(paths["code"])
        assert audited_read_bytes(paths["secret"],expected_sha256=secret_sha)==secret
        assert audited_create_bytes(paths["asset"],b"synthetic model bytes")>0
        return threading.get_native_id()

with AuditSpanWriter(log,options=WriterOptions(engine=engine,pod_uid=pod,async_write=False,runtime_fail_closed=True)) as writer:
    collector=SysAuditCollector(writer,pod_uid=pod)
    install_sys_audit_hook(collector)
    try:
        deserialize()
        collector.mark_startup_complete()
        with request_context("chatcmpl-"+"f"*32):
            with active_batch_context([native,"e"*32]):
                deserialize()
                audited_read_bytes(paths["secret"])
        worker=Worker()
        identity=(native,"chatcmpl-"+gateway) if engine=="vllm" else native
        install_audit_hooks([HookSpec(worker,"work","tokenize",input_extractor=lambda:private,
            request_id_extractor=lambda:identity)],writer)
        print(json.dumps({"phase":"ready"}),flush=True)
        if sys.stdin.readline().strip()!="go":
            raise RuntimeError("local test synchronization incomplete")
        with request_context("chatcmpl-"+"f"*32):
            with ThreadPoolExecutor(max_workers=1) as pool:
                tid=pool.submit(copy_context().run,worker.work).result(timeout=10)
        deserialize()
        assert collector.hook_errors==0
    finally:
        uninstall_sys_audit_hook()
print(json.dumps({"phase":"finished","engine":engine,"pod":pod,"request_id":gateway,
    "native":native,"pid":os.getpid(),"tid":tid,"log":str(log),
    "paths":{key:str(value) for key,value in paths.items()},"scope":"local Python fixture"}),flush=True)
