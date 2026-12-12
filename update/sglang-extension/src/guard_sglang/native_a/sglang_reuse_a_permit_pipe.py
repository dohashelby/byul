"""Bounded private pipe transport for opt-in pre-relay exact registration.

No listener/network/Kubernetes client/credential is created. Main owns process
launch, private inherited FDs and its existing approved target-file transport.
Unchanged Runtime/default/vLLM execution never imports or selects this module.
"""
import base64
import json
import os
import re
import select
import stat
import threading
import time

from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash


class _PrivatePipe:
    def __init__(self,read_fd,write_fd,timeout_ms):
        if (any(type(fd) is not int or fd<3 or not stat.S_ISFIFO(os.fstat(fd).st_mode)
                for fd in (read_fd,write_fd)) or read_fd==write_fd
                or type(timeout_ms) is not int or not 1<=timeout_ms<=1000):
            raise ValueError('SGLANG_PERMIT_PRIVATE_PIPE_INVALID')
        self.read_fd=read_fd;self.write_fd=write_fd;self.timeout_ms=timeout_ms;self.buffer=b''
        self.lock=threading.Lock()

    def deadline(self):return time.monotonic()+self.timeout_ms/1000

    def send(self,document,deadline):
        wire=canonical_json(document)+b'\n'
        if len(wire)>8192:raise ValueError('SGLANG_PERMIT_PIPE_BOUND_EXCEEDED')
        while wire:
            remaining=deadline-time.monotonic()
            if remaining<=0 or not select.select([], [self.write_fd], [],remaining)[1]:
                raise ValueError('SGLANG_PERMIT_PIPE_TIMEOUT')
            # One private writer, <=PIPE_BUF writes, no blocking flags changed.
            size=min(4096,os.fpathconf(self.write_fd,'PC_PIPE_BUF'),len(wire))
            count=os.write(self.write_fd,wire[:size])
            if count<=0:raise ValueError('SGLANG_PERMIT_PIPE_CLOSED')
            wire=wire[count:]

    def receive(self,deadline):
        while b'\n' not in self.buffer:
            remaining=deadline-time.monotonic()
            if remaining<=0 or not select.select([self.read_fd],[],[],remaining)[0]:
                raise ValueError('SGLANG_PERMIT_PIPE_TIMEOUT')
            raw=os.read(self.read_fd,4096)
            if not raw:raise ValueError('SGLANG_PERMIT_PIPE_CLOSED')
            self.buffer+=raw
            if len(self.buffer)>8192:raise ValueError('SGLANG_PERMIT_PIPE_BOUND_EXCEEDED')
        line,self.buffer=self.buffer.split(b'\n',1)
        try:doc=json.loads(line)
        except Exception:raise ValueError('SGLANG_PERMIT_PIPE_DOCUMENT_INVALID') from None
        if type(doc) is not dict or canonical_json(doc)!=line:
            raise ValueError('SGLANG_PERMIT_PIPE_DOCUMENT_INVALID')
        return doc


class SglangPermitPipePublisher(_PrivatePipe):
    """Gateway publisher callback. Never resends a request or a permit message."""
    def __call__(self,case_id,raw):
        if (type(case_id) is not str or re.fullmatch(r'[0-7]-(?:before|after)',case_id) is None
                or type(raw) is not bytes or not 0<len(raw)<=4096):
            raise ValueError('SGLANG_PERMIT_PIPE_INPUT_INVALID')
        with self.lock:
            control=os.urandom(16).hex();digest=sha256_hex(raw);deadline=self.deadline()
            self.send({'schema':'guard-sglang-private-case-permit-publish/1','control_id':control,
                'case_id':case_id,'permit_sha256':digest,'wire_b64':base64.b64encode(raw).decode()},deadline)
            ack=self.receive(deadline)
            if (set(ack)!={'schema','control_id','case_id','permit_sha256','committed'}
                    or ack['schema']!='guard-sglang-private-case-permit-ack/1' or ack['control_id']!=control
                    or ack['case_id']!=case_id or ack['permit_sha256']!=digest or type(ack['committed']) is not bool):
                raise ValueError('SGLANG_PERMIT_PIPE_ACK_UNMATCHED')
            return {'case_id':case_id,'permit_sha256':digest,'committed':ack['committed'],
                    'producer_authenticated':False}


class SglangPermitPipeRelay(_PrivatePipe):
    """Main-side source-qualified control, using its approved target transport."""
    def __init__(self,read_fd,write_fd,timeout_ms,*,allowed_cases,publish_target):
        super().__init__(read_fd,write_fd,timeout_ms)
        if (type(allowed_cases) is not tuple or not 1<=len(allowed_cases)<=16
                or len(set(allowed_cases))!=len(allowed_cases)
                or any(type(name) is not str or re.fullmatch(r'[0-7]-(?:before|after)',name) is None for name in allowed_cases)
                or not callable(publish_target)):
            raise ValueError('SGLANG_PERMIT_PIPE_RELAY_INVALID')
        self.allowed=allowed_cases;self.publish_target=publish_target;self.seen=set()

    def serve_one(self):
        with self.lock:
            deadline=self.deadline();doc=self.receive(deadline)
            if (set(doc)!={'schema','control_id','case_id','permit_sha256','wire_b64'}
                    or doc['schema']!='guard-sglang-private-case-permit-publish/1'
                    or type(doc['control_id']) is not str or re.fullmatch('[0-9a-f]{32}',doc['control_id']) is None
                    or doc['case_id'] not in self.allowed or doc['case_id'] in self.seen
                    or not _hash(doc['permit_sha256']) or type(doc['wire_b64']) is not str
                    or not 0<len(doc['wire_b64'])<=5500):
                raise ValueError('SGLANG_PERMIT_PIPE_RELAY_DOCUMENT_INVALID')
            try:raw=base64.b64decode(doc['wire_b64'],validate=True)
            except Exception:raise ValueError('SGLANG_PERMIT_PIPE_RELAY_DOCUMENT_INVALID') from None
            if not 0<len(raw)<=4096 or sha256_hex(raw)!=doc['permit_sha256']:
                raise ValueError('SGLANG_PERMIT_PIPE_RELAY_DOCUMENT_INVALID')
            self.seen.add(doc['case_id']);committed=False
            try:
                ack=self.publish_target(doc['case_id'],raw)
                committed=(type(ack) is dict and ack.get('case_id')==doc['case_id'] and ack.get('committed') is True
                    and ack.get('permit_sha256')==doc['permit_sha256'])
            except Exception:pass
            self.send({'schema':'guard-sglang-private-case-permit-ack/1','control_id':doc['control_id'],
                'case_id':doc['case_id'],'permit_sha256':doc['permit_sha256'],'committed':committed},deadline)
            return {'case_id':doc['case_id'],'permit_sha256':doc['permit_sha256'],
                    'committed':committed,'producer_authenticated':False}
