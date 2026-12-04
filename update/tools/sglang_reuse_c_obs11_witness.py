"""Wrap existing approved read/notice producers with their own process clocks.

No HTTP client, deployment, fault injection or credentials. Main supplies the
existing bounded GET action; acknowledgement reuses the existing local producer.
"""
import os
from pathlib import Path
import re
import time

from guard.models import canonical_json, sha256_hex
from guard.adapters.sglang_audit_auth_obs11_witness import MANAGEMENT_RECORD
from tools import sglang_env_s_obs11_notice as notice


def _context():
    if os.name!='posix':raise ValueError('C_OBS11_WITNESS_POSIX_REQUIRED')
    boot=Path('/proc/sys/kernel/random/boot_id').read_bytes()
    if not re.fullmatch(rb'[0-9a-f-]{36}\n',boot):raise ValueError('C_OBS11_WITNESS_BOOT_INVALID')
    fields=Path('/proc/self/stat').read_text().rpartition(')')[2].split()
    return sha256_hex(boot),{'pid':os.getpid(),'uid':os.geteuid(),'start_ticks':int(fields[19])}


def _directory(path):
    path=Path(path).absolute()
    if not path.parent.is_dir() or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('C_OBS11_WITNESS_NEW_DIRECTORY_REQUIRED')
    path.mkdir(mode=0o700)
    if path.stat().st_mode&0o777!=0o700 or path.stat().st_uid!=os.geteuid():
        raise ValueError('C_OBS11_WITNESS_PRIVATE_DIRECTORY_REQUIRED')
    return path


def _write(directory,name,raw):
    fd=os.open(directory/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {'path':str(directory/name),'sha256':sha256_hex(raw)}


def _scope(scope_sha256):
    if type(scope_sha256) is not str or not re.fullmatch('[0-9a-f]{64}',scope_sha256):
        raise ValueError('C_OBS11_WITNESS_SCOPE_INVALID')


def capture_readonly_request(action, *, scope_sha256, record, case, method, path, output):
    """Call exactly one already-approved action; no retries or target selection.

    action() returns (status, exact body bytes). Main must bind this callback to
    the actual owned listener and authenticate the resulting capture separately.
    """
    _scope(scope_sha256)
    if (not callable(action) or type(record) is not str or record!=MANAGEMENT_RECORD
            or case not in {'normal','outage'} or method!='GET' or path not in {'/ready','/metrics','/v1/models'}):
        raise ValueError('C_OBS11_WITNESS_READ_SCOPE_INVALID')
    boot,process=_context();directory=_directory(output)
    before_mono,before_wall=time.monotonic_ns(),time.time_ns()
    try:
        status,raw=action()
        after_wall,after_mono=time.time_ns(),time.monotonic_ns()
        after_boot,after_process=_context()
        if (type(status) is not int or status!=200 or type(raw) is not bytes or len(raw)>262144
                or boot!=after_boot or process!=after_process or after_wall<before_wall or after_mono<before_mono):
            raise ValueError('C_OBS11_WITNESS_READ_RESULT_INVALID')
        body_ref=_write(directory,'response.bin',raw)
        receipt={'schema':'guard-obs11-readonly-request-receipt/1','scope_sha256':scope_sha256,
            'record':record,'case':case,'method':method,'path':path,'status':status,
            'response_sha256':body_ref['sha256'],'response_bytes':len(raw),
            'clock':{'boot_sha256':boot,'epoch_ns':[before_wall,after_wall],'monotonic_ns':[before_mono,after_mono]},
            'process':process,'producer_source_sha256':sha256_hex(Path(__file__).read_bytes())}
        return {'receipt':_write(directory,'request-receipt.json',canonical_json(receipt)),'response':body_ref,
                'producer_authenticated':False,'independent_event_verified':False,'whole_scope_complete':False}
    except Exception as error:
        _write(directory,'request-failure.json',canonical_json({'schema':'guard-obs11-request-failure/1',
            'scope_sha256':scope_sha256,'error_type':type(error).__name__,
            'action_may_have_started':True,'retry_authorized':False}))
        raise


def acknowledge_with_context(marker, *, scope_sha256, output):
    """Wrap the original acknowledgement in a separately invoked receiver.

    Main runs this receiver in a distinct producer process. Running it in the
    requester/collector process does not establish independence.
    """
    _scope(scope_sha256);boot,process=_context();directory=_directory(output)
    marker_raw=Path(marker).read_bytes()
    before_mono,before_wall=time.monotonic_ns(),time.time_ns()
    notice.acknowledge(Path(marker),directory/'ack')
    after_wall,after_mono=time.time_ns(),time.monotonic_ns()
    after_boot,after_process=_context()
    ack_path=directory/'ack'/notice.ACK_FILE;ack_raw=ack_path.read_bytes()
    if boot!=after_boot or process!=after_process or after_wall<before_wall or after_mono<before_mono:
        raise ValueError('C_OBS11_RECEIVER_CONTEXT_CHANGED')
    context={'schema':'guard-obs11-receiver-context/1','scope_sha256':scope_sha256,
        'marker_sha256':sha256_hex(marker_raw),'ack_sha256':sha256_hex(ack_raw),
        'clock':{'boot_sha256':boot,'epoch_ns':[before_wall,after_wall],'monotonic_ns':[before_mono,after_mono]},
        'process':process,'producer_source_sha256':sha256_hex(Path(__file__).read_bytes())}
    return {'context':_write(directory,'receiver-context.json',canonical_json(context)),
        'acknowledgement':{'path':str(ack_path),'sha256':sha256_hex(ack_raw)},
        'producer_authenticated':False,'independent_event_verified':False,'whole_scope_complete':False}
