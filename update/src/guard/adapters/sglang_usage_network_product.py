"""Saved usage originals to product observations, with reporting gaps explicit."""
import re
import os
import stat

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_usage_network_delivery import project_originals, _candidate

_HASH = re.compile('[0-9a-f]{64}')


def read_product_usage(path, pin, *, env, values, target_sha256, session, namespace, check_id):
    """Read existing receiver metadata; a payload match is never an engine send.

    OBS-04 has no receiver-silence or initial/periodic prohibition producer in
    the reviewed trace/socket format. OBS-05 keeps actual receiver samples and
    exact payload hashes separate from missing engine operation and clock scope.
    """
    def original(ref, limit, *, empty=False):
        if ref is None:
            return None
        if (type(ref) is not dict or set(ref) != {'path','sha256'}
                or type(ref['path']) is not str or not ref['path']
                or type(ref['sha256']) is not str or not _HASH.fullmatch(ref['sha256'])):
            raise ValueError('USAGE_SAVED_ORIGINAL_REFERENCE_INVALID')
        if empty and ref['sha256']==sha256_hex(b''):
            # Source dependency() intentionally refuses empty source files.
            # Empty report journals are a distinct supported input: read only
            # an exact empty regular file, with no permissive retry/fallback.
            selected=os.lstat(ref['path'])
            fd=os.open(ref['path'],os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0))
            try:
                before=os.fstat(fd)
                with os.fdopen(fd,'rb',closefd=False) as stream:
                    raw=stream.read(1)
                after,current=os.fstat(fd),os.lstat(ref['path'])
                identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
                if (not all(stat.S_ISREG(s.st_mode) and s.st_size==0 for s in (selected,before,after,current))
                        or len({identity(s) for s in (selected,before,after,current)})!=1 or raw!=b''):
                    raise ValueError('USAGE_EMPTY_ORIGINAL_UNSTABLE')
            finally:
                os.close(fd)
        else:
            raw = dependency(ref['path'],ref['sha256'])
        if len(raw)>limit:
            raise ValueError('USAGE_SAVED_ORIGINAL_TOO_LARGE')
        return raw

    raw = original({'path':path,'sha256':pin},65536)
    bundle = strict_json(raw,limit=65536)
    keys = {'schema','check_id','environment_sha256','target_sha256','session','namespace',
            'receipts','digests','payloads','candidate'}
    if (type(bundle) is not dict or set(bundle)!=keys
            or bundle['schema']!='guard-usage-saved-originals/1' or bundle['check_id']!=check_id
            or check_id not in {'OBS-04','OBS-05'} or not env.hash_ok()
            or bundle['environment_sha256']!=env.ref().sha256
            or bundle['target_sha256']!=target_sha256 or bundle['session']!=session
            or type(session) is not str or not re.fullmatch('[0-9a-f]{32}',session)
            or bundle['namespace']!=namespace):
        raise ValueError('USAGE_SAVED_EXECUTION_SCOPE_MISMATCH')
    candidate_raw = original(bundle['candidate'],4*1024**2)
    candidate = strict_json(candidate_raw,limit=4*1024**2) if candidate_raw is not None else None
    if candidate is not None:
        _candidate(candidate,env.ref().sha256,target_sha256)
        if (candidate['check_id']!=check_id
                or candidate['native']['projection'].get('session')!=session):
            raise ValueError('USAGE_SAVED_CANDIDATE_POLICY_OR_SESSION_MISMATCH')
    gaps = ['actual_usage_generation_send_producer_not_identified_in_reviewed_sources',
            'sender_operation_and_purpose_unverified','receiver_generation_and_clock_context_missing']
    observations = {'usage_policy_forbidden':{'value':not values['usage_allowed'],'collected':True},
        'usage_send_sensor_available':{'value':False,'collected':True}}
    usage = None
    if check_id=='OBS-04':
        if values['usage_allowed'] is not False or any(bundle[k] is not None for k in ('receipts','digests','payloads')):
            raise ValueError('USAGE_FORBIDDEN_ORIGINALS_SEPARATE_SCOPE_REQUIRED')
        gaps.extend(['initial_effective_usage_prohibition_original_missing',
            'periodic_effective_usage_prohibition_original_missing','approved_report_path_reads_unavailable'])
        # Never populate empty reports/receipts from absent socket events.
    else:
        if values['usage_allowed'] is not True:
            raise ValueError('USAGE_ALLOWED_ORIGINALS_POLICY_REQUIRED')
        payloads = None
        if bundle['payloads'] is not None:
            refs = bundle['payloads']
            if type(refs) is not list or len(refs)>512:
                raise ValueError('USAGE_SAVED_PAYLOAD_REFERENCES_INVALID')
            payloads = {}
            for ref in refs:
                content = original(ref,2048)
                if content is None or ref['sha256'] in payloads:
                    raise ValueError('USAGE_SAVED_PAYLOAD_REFERENCES_INVALID')
                payloads[ref['sha256']] = content
        usage = project_originals(version=env.engine.version,namespace=namespace,allowed_policy=values,
            receipts_raw=original(bundle['receipts'],2*1024**2,empty=True),
            digests_raw=original(bundle['digests'],2*1024**2,empty=True),sender_payloads=payloads,
            sender_candidate=candidate,expected_environment_sha256=env.ref().sha256,
            expected_target_sha256=target_sha256)
        gaps.extend(usage['gaps'])
        # These are actual saved receiver-file samples, not authenticated engine
        # send/arrival proof. No fields/sinks/report-observed predicate is raised.
        observations['usage_sink_receipts'] = {
            'value':[dict(row,engine_sender_verified=False,receiver_clock_provenance_verified=False)
                     for row in usage['receiver_receipts']] if bundle['receipts'] is not None else None,
            'collected':bundle['receipts'] is not None}
    return {'schema':'guard-usage-saved-product-review/1','check_id':check_id,'bundle_sha256':pin,
        'data_origin':'EXAMPLE' if env.data_origin.value=='EXAMPLE' or usage and usage['data_origin']=='EXAMPLE' else 'DECLARED',
        'observations':observations,'usage_originals':usage,
        'implementation_gap':'approved_format_engine_generation_completed_send_producer_not_identified',
        'initial_and_periodic_policy_observations_available':False,
        'configured_input_missing':{k:bundle[k] is None for k in ('receipts','digests','payloads','candidate')},
        'gaps':sorted(set(gaps)),'engine_sender_verified':False,'whole_scope_complete':False}
