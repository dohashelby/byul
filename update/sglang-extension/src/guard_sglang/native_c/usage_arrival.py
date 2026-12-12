"""Protected callback for the existing main SGLang receiver, not another server."""
import base64
from datetime import datetime,timezone
import inspect
import os
from pathlib import Path
import re
import socket
import ssl
import threading
import time
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .usage_settings_sensor import _fields

HASH=re.compile('[0-9a-f]{64}')


def _check_preparation(prepared):
    keys={'schema','scope','scope_sha256','allowed_fields','receiver_started','sender_supported','target_transport_and_clock_pending'}
    scope_keys={'plan_sha256','policy_sha256','environment_sha256','version','sink_id_sha256','side'}
    if (type(prepared) is not dict or set(prepared)!=keys or prepared['schema']!='guard-sglang-usage-receiver-preparation/1'
            or type(prepared['scope']) is not dict or set(prepared['scope'])!=scope_keys
            or prepared['scope']['version'] not in {'0.5.22','0.5.23'}
            or prepared['scope']['side']!={'0.5.22':'baseline','0.5.23':'candidate'}[prepared['scope']['version']]
            or any(type(prepared['scope'][k]) is not str or HASH.fullmatch(prepared['scope'][k]) is None for k in scope_keys if k.endswith('_sha256'))
            or sha256_hex(canonical_json(prepared['scope']))!=prepared['scope_sha256']
            or type(prepared['allowed_fields']) is not list or not 0<len(prepared['allowed_fields'])<=128
            or any(type(x) is not str or re.fullmatch('[A-Za-z_][A-Za-z0-9_.-]{0,63}',x) is None for x in prepared['allowed_fields'])
            or len(set(prepared['allowed_fields']))!=len(prepared['allowed_fields'])
            or prepared['receiver_started'] is not False or prepared['sender_supported'] is not None
            or prepared['target_transport_and_clock_pending'] is not True):
        raise ValueError('C_USAGE_RECEIVER_PREPARATION_INVALID')


def _arrival(raw,prepared):
    if type(raw) is not bytes or not raw.endswith(b'\n') or len(raw.splitlines())!=1:
        raise ValueError('C_USAGE_ARRIVAL_LINE_REQUIRED')
    value=strict_json(raw,limit=32768)
    keys={'schema','scope_sha256','receiver_generation','received_at','receiver_monotonic_ns','payload_sha256',
        'payload_bytes','allowed_fields_seen','unapproved_field_count','tls','sender_authenticated'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-owned-usage-arrival/1'
            or value['scope_sha256']!=prepared['scope_sha256'] or type(value['receiver_generation']) is not str
            or re.fullmatch('[0-9a-f]{32}',value['receiver_generation']) is None
            or type(value['payload_sha256']) is not str or HASH.fullmatch(value['payload_sha256']) is None
            or type(value['payload_bytes']) is not int or not 0<value['payload_bytes']<=65536
            or type(value['receiver_monotonic_ns']) is not int or not 0<value['receiver_monotonic_ns']<2**63
            or type(value['allowed_fields_seen']) is not list or value['allowed_fields_seen']!=sorted(set(value['allowed_fields_seen']))
            or not set(value['allowed_fields_seen'])<=set(prepared['allowed_fields'])
            or type(value['unapproved_field_count']) is not int or not 0<=value['unapproved_field_count']<=128
            or type(value['tls']) is not bool or value['sender_authenticated'] is not False):
        raise ValueError('C_USAGE_ARRIVAL_SCOPE_INVALID')
    at=datetime.fromisoformat(value['received_at'])
    if at.tzinfo is None or at.utcoffset() is None:raise ValueError('C_USAGE_RECEIVER_UTC_REQUIRED')
    delta=at.astimezone(timezone.utc)-datetime(1970,1,1,tzinfo=timezone.utc)
    epoch_ns=((delta.days*86400+delta.seconds)*1000000+delta.microseconds)*1000
    return value,epoch_ns


def _clock():return {'epoch_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns()}


def _process():
    stat=Path('/proc/self/stat').read_text();start=int(stat.rsplit(')',1)[1].split()[19])
    digest=lambda p:sha256_hex(Path(p).read_bytes())
    return {'pid':os.getpid(),'uid':os.getuid(),'start_ticks':start,
        'pid_namespace':os.stat('/proc/self/ns/pid').st_ino,'time_namespace':os.stat('/proc/self/ns/time').st_ino,
        'boot_sha256':digest('/proc/sys/kernel/random/boot_id'),'time_offsets_sha256':digest('/proc/self/timens_offsets')}


class BoundArrivalWriter:
    """Pass as receive=; bind the returned official Handler.do_POST before serving.

    Exact code-object execution is an additional observation, never a live role
    issuer or authentication of the engine sender. The original arrival bytes
    remain independently hashed and never acquire a copied sender timestamp.
    """
    def __init__(self,prepared,*,journal_path,target_sha256,session,attempt,main_source_sha256):
        _check_preparation(prepared)
        if (any(type(x) is not str or HASH.fullmatch(x) is None for x in (target_sha256,main_source_sha256))
                or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
                or type(attempt) is not int or not 1<=attempt<=1000000):
            raise ValueError('C_USAGE_CAPTURE_SCOPE_REQUIRED')
        self.prepared=strict_json(canonical_json(prepared),limit=65536)
        self.target_sha256,self.session,self.attempt=target_sha256,session,attempt
        self.main_source_sha256=main_source_sha256;self.handler_code=None;self.lock=threading.Lock();self.count=0
        path=Path(journal_path).absolute()
        if any(x.is_symlink() for x in (path,*path.parents)):raise ValueError('C_USAGE_CAPTURE_PRIVATE_PATH_REQUIRED')
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            st=os.fstat(parent)
            if st.st_uid!=os.getuid() or st.st_mode&0o077:raise ValueError('C_USAGE_CAPTURE_PRIVATE_OWNER_REQUIRED')
            self.fd=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
        finally:os.close(parent)
        self.path=path

    def bind_handler(self,handler):
        if (self.handler_code is not None or not inspect.isfunction(handler)
                or handler.__code__.co_qualname!='open_usage_sink.<locals>.Handler.do_POST'
                or sha256_hex(Path(handler.__code__.co_filename).read_bytes())!=self.main_source_sha256):
            raise ValueError('C_USAGE_OFFICIAL_HANDLER_BINDING_REQUIRED')
        self.handler_code=handler.__code__

    def __call__(self,raw):
        frame=inspect.currentframe().f_back
        try:
            if self.handler_code is None or frame.f_code is not self.handler_code:
                raise ValueError('C_USAGE_UNBOUND_CALLER')
            first=_clock();value,arrival_epoch=_arrival(raw,self.prepared);process=_process();last=_clock()
            connection=_fields(frame.f_locals.get('self')).get('connection')
            socket_observed=type(connection) in {socket.socket,ssl.SSLSocket}
            row={'schema':'guard-sglang-bound-usage-arrival/1','scope_sha256':self.prepared['scope_sha256'],
                'target_sha256':self.target_sha256,'session':self.session,'attempt':self.attempt,
                'official_source_sha256':self.main_source_sha256,'callback_source_sha256':sha256_hex(Path(__file__).read_bytes()),
                'official_arrival_raw_b64':base64.b64encode(raw).decode(),'official_arrival_raw_sha256':sha256_hex(raw),
                'official_arrival_line_sha256':sha256_hex(raw[:-1]),'receiver_process':process,
                'callback_clock':{'epoch_ns':[first['epoch_ns'],last['epoch_ns']],
                    'monotonic_ns':[first['monotonic_ns'],last['monotonic_ns']]},
                'arrival_clock_ordered_before_callback':arrival_epoch<=last['epoch_ns'] and value['receiver_monotonic_ns']<=first['monotonic_ns'],
                'official_handler_code_observed':True,'receiver_socket_observed':socket_observed,
                'sender_authenticated':False,'receiver_role_authenticated':False,'whole_check_verified':False}
            encoded=canonical_json(row)+b'\n'
            with self.lock:
                if self.fd is None or self.count>=512 or os.fstat(self.fd).st_size>2*1024**2:
                    raise ValueError('C_USAGE_CAPTURE_CLOSED_OR_BOUND')
                position=0
                while position<len(encoded):
                    count=os.write(self.fd,encoded[position:])
                    if count<=0:raise OSError('C_USAGE_CAPTURE_INCOMPLETE_WRITE')
                    position+=count
                os.fsync(self.fd);self.count+=1
        except (ValueError,TypeError,KeyError):
            raise OSError('C_USAGE_CAPTURE_REJECTED') from None
        finally:del frame

    def close(self):
        with self.lock:
            if self.fd is not None:os.close(self.fd);self.fd=None


def review_bound_arrivals(prepared,raw,*,target_sha256,session,attempt,main_source_sha256):
    _check_preparation(prepared)
    if type(raw) is not bytes or len(raw)>2*1024**2 or raw and not raw.endswith(b'\n'):
        raise ValueError('C_USAGE_CAPTURE_JOURNAL_INVALID')
    lines=raw.splitlines();result=[]
    if len(lines)>512:raise ValueError('C_USAGE_CAPTURE_JOURNAL_BOUND')
    for line in lines:
        value=strict_json(line,limit=65536)
        keys={'schema','scope_sha256','target_sha256','session','attempt','official_source_sha256','callback_source_sha256',
            'official_arrival_raw_b64','official_arrival_raw_sha256','official_arrival_line_sha256','receiver_process',
            'callback_clock','arrival_clock_ordered_before_callback','official_handler_code_observed','receiver_socket_observed',
            'sender_authenticated','receiver_role_authenticated','whole_check_verified'}
        if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-bound-usage-arrival/1'
                or value['scope_sha256']!=prepared['scope_sha256'] or value['target_sha256']!=target_sha256
                or value['session']!=session or value['attempt']!=attempt or value['official_source_sha256']!=main_source_sha256
                or value['callback_source_sha256']!=sha256_hex(Path(__file__).read_bytes())
                or value['official_handler_code_observed'] is not True
                or any(value[k] is not False for k in ('sender_authenticated','receiver_role_authenticated','whole_check_verified'))):
            raise ValueError('C_USAGE_CAPTURE_BINDING_INVALID')
        original=base64.b64decode(value['official_arrival_raw_b64'],validate=True);arrival,_=_arrival(original,prepared)
        if sha256_hex(original)!=value['official_arrival_raw_sha256'] or sha256_hex(original[:-1])!=value['official_arrival_line_sha256']:
            raise ValueError('C_USAGE_CAPTURE_ORIGINAL_CHANGED')
        process=value['receiver_process'];clock=value['callback_clock']
        if (type(process) is not dict or set(process)!={'pid','uid','start_ticks','pid_namespace','time_namespace','boot_sha256','time_offsets_sha256'}
                or any(type(process[k]) is not int or process[k]<(0 if k=='uid' else 1) for k in ('pid','uid','start_ticks','pid_namespace','time_namespace'))
                or any(type(process[k]) is not str or HASH.fullmatch(process[k]) is None for k in ('boot_sha256','time_offsets_sha256'))
                or type(clock) is not dict or set(clock)!={'epoch_ns','monotonic_ns'}
                or any(type(clock[k]) is not list or len(clock[k])!=2 or any(type(x) is not int or x<=0 for x in clock[k]) for k in clock)
                or clock['monotonic_ns'][1]<clock['monotonic_ns'][0]
                or type(value['arrival_clock_ordered_before_callback']) is not bool or type(value['receiver_socket_observed']) is not bool):
            raise ValueError('C_USAGE_CAPTURE_CONTEXT_INVALID')
        result.append({'original_receipt':arrival,'official_arrival_raw_sha256':value['official_arrival_raw_sha256'],
            'binding_line_sha256':sha256_hex(line),'receiver_process':process,'callback_clock':clock,
            'receiver_socket_observed':value['receiver_socket_observed'],
            'arrival_clock_ordered_before_callback':value['arrival_clock_ordered_before_callback'],
            'same_engine_send_verified':False,'independent_arrival_authenticated':False})
    return {'schema':'guard-sglang-bound-usage-arrival-review/1','journal_sha256':sha256_hex(raw),
        'receipts':result,'sender_authenticated':False,'whole_check_verified':False}
