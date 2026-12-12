"""Explicit SGLang composition of the unchanged original HTTP transport.

Original route selection, safe probes, authorization stimuli, body sanitizer,
timeouts, generation verification and judges remain upstream implementations.
"""
from pathlib import Path
from copy import deepcopy
import re
from guard.models import canonical_json,sha256_hex
from .asset_sources import asset_bytes
from .candidate_recording_files import _context
from .gateway_auth import BASE_SHA256
from . import role_probe_monitor as sensor

PROBE_SHA256='ffa7d7f44236818ae0842344f88f2ec01c2f75ed5b4a0a6032cd6fb38a36587d'
_MONITOR_WITH_CONNECTION_SOCKET_SHA256 = '1d34a86db9b5934da19b24b4929c2336d34a6fda4749955975a970e9594cd67d'
_CONNECTION_SOCKET = b"                channel=vars(conn).get('sock');local_hash=peer_hash=None;channel_kind=None\n"
_CLOSING_RESPONSE_SOCKET = b"""                if channel is None and vars(resp).get('will_close') is True:
                    import io
                    stream=vars(resp).get('fp')
                    if type(stream) is io.BufferedReader and type(stream.raw) is socket.SocketIO:
                        channel=vars(stream.raw).get('_sock')
"""
def _hash(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def _int(v):return type(v) is int and 0<=v<2**63


def validate_scope(scope):
    if (type(scope) is not dict or set(scope)!={'schema','engine_version','environment_sha256','policy_sha256','plan_sha256','target_sha256','attempt_sha256'}
            or scope['schema']!='guard-sglang-role-probe-scope/1' or scope['engine_version'] not in {'0.5.22','0.5.23'}
            or any(not _hash(scope[k]) for k in scope if k not in {'schema','engine_version'})):
        raise ValueError('C_ROLE_PROBE_SELECTED_SCOPE_REQUIRED')
    return sha256_hex(canonical_json(scope))


def original_probe_bytes():
    from guard.runtime import kubernetes_routes
    p=Path(kubernetes_routes.__file__).parent/'assets/http_probe_v1.py.txt';raw=p.read_bytes()
    if sha256_hex(raw)!=PROBE_SHA256:raise ValueError('C_ROLE_PROBE_UPSTREAM_SOURCE_CHANGED')
    return raw


def build_program(scope,*,require_monitor=False,observe_closing_socket=False):
    validate_scope(scope)
    if type(require_monitor) is not bool:raise ValueError('C_ROLE_PROBE_MONITOR_SELECTION_INVALID')
    # The program is itself source-pinned. Re-reading canonical JSON must not
    # change its bytes merely because dict insertion order was different.
    from guard.runtime.bounded import strict_json
    scope=strict_json(canonical_json(scope),limit=4096)
    base=asset_bytes('vllm_lifecycle_sensor.py');source=original_probe_bytes()
    if sha256_hex(base)!=BASE_SHA256:raise ValueError('C_ROLE_PROBE_BASE_CHANGED')
    observer=Path(sensor.__file__).read_bytes()
    if type(observe_closing_socket) is not bool:
        raise ValueError('C_ROLE_PROBE_SOCKET_SELECTION_INVALID')
    if observe_closing_socket:
        # HTTP/1.0 detaches the connection at getresponse; its exact response
        # reader still owns the same socket until the original body read.
        if sha256_hex(observer) != _MONITOR_WITH_CONNECTION_SOCKET_SHA256 or observer.count(_CONNECTION_SOCKET) != 1:
            raise ValueError('C_ROLE_PROBE_CLOSING_SOCKET_SOURCE_CHANGED')
        observer = observer.replace(_CONNECTION_SOCKET, _CONNECTION_SOCKET + _CLOSING_RESPONSE_SOCKET, 1)
    # Existing original watchdog duration/whole-run budget is unchanged. All
    # credential-bearing requests are still read only from stdin by this
    # process; none is embedded in code, command args, environment or receipts.
    program='''import math,os,sys,threading,json,types,hashlib
limit=float(sys.argv[1])
if not math.isfinite(limit) or not 0<limit<=300:sys.exit(124)
watchdog=threading.Timer(limit,lambda:os._exit(124));watchdog.daemon=True;watchdog.start()
def load(name,raw,pin):
    if hashlib.sha256(raw).hexdigest()!=pin:raise RuntimeError('C_ROLE_PROBE_PROGRAM_CHANGED')
    m=types.ModuleType(name);m.__file__=name
    exec(compile(raw,name,'exec',dont_inherit=True,optimize=0),vars(m));return m
base=load('_sglang_owned_probe_base',__BASE__,__BASE_SHA__)
sensor=load('_sglang_owned_probe_monitor',__MONITOR__,__MONITOR_SHA__)
spec=json.loads(sys.stdin.read())
results=sensor.run_original_batch(__SOURCE__,source_sha256=__SOURCE_SHA__,base=base,scope=__SCOPE__,spec=spec__REQUIRE__)
sys.stdout.write(json.dumps(results,ensure_ascii=False))
'''
    program=program.replace('__REQUIRE__',',require_monitor=True' if require_monitor else '')
    for token,value in [('__BASE__',base),('__BASE_SHA__',BASE_SHA256),('__MONITOR__',observer),
        ('__MONITOR_SHA__',sha256_hex(observer)),('__SOURCE__',source),('__SOURCE_SHA__',PROBE_SHA256),('__SCOPE__',scope)]:
        program=program.replace(token,repr(value))
    return program


def read_probe_receipt(value,scope):
    scope_sha=validate_scope(scope)
    if (type(value) is not dict or set(value)!={'receipt','accounting','monitor_installed'} or type(value['monitor_installed']) is not bool
            or type(value['accounting']) is not dict or set(value['accounting'])!={'calls','returns','open_calls','metadata_losses','function_code_unchanged','producer_authenticated'}):
        raise ValueError('C_ROLE_PROBE_RECORDING_INVALID')
    counts=value['accounting']
    if (any(not _int(counts[k]) for k in ('calls','returns','open_calls','metadata_losses')) or counts['calls']>64
            or type(counts['function_code_unchanged']) is not bool or counts['producer_authenticated'] is not False):raise ValueError('C_ROLE_PROBE_ACCOUNTING_INVALID')
    receipt=value['receipt'];complete=False
    if receipt is not None:
        if (type(receipt) is not dict or set(receipt)!={'schema','scope_sha256','source_sha256','context','logical_id_sha256','started_ns','management_request_id_sha256','header','finished_ns','returned_outcome','producer_authenticated','independent_clock_calibrated','whole_check_verified'}
                or receipt['schema']!='guard-sglang-role-probe-receipt/1' or receipt['scope_sha256']!=scope_sha or receipt['source_sha256']!=PROBE_SHA256
                or not _context(receipt['context']) or not _hash(receipt['logical_id_sha256'])
                or receipt['management_request_id_sha256'] is not None and not _hash(receipt['management_request_id_sha256'])
                or not _int(receipt['started_ns']) or not _int(receipt['finished_ns']) or receipt['started_ns']>receipt['finished_ns']
                or any(receipt[k] is not False for k in ('producer_authenticated','independent_clock_calibrated','whole_check_verified'))
                or not (type(receipt['returned_outcome']) is int and 100<=receipt['returned_outcome']<=599
                    or type(receipt['returned_outcome']) is str and receipt['returned_outcome'] in {'connected','timeout','refused','unreachable','dns_error','error'})):
            raise ValueError('C_ROLE_PROBE_RECEIPT_INVALID')
        header=receipt['header']
        if header is not None:
            if (type(header) is not dict or set(header)!={'request_header_sha256','response_header_sha256','request_id_origin','header_id_count','status','received_monotonic_ns','received_wall_ns','local_endpoint_sha256','peer_endpoint_sha256','channel_kind'}
                    or header['request_header_sha256'] is not None and not _hash(header['request_header_sha256'])
                    or not _int(header['header_id_count']) or header['header_id_count']>256
                    or header['response_header_sha256'] is not None and (not _hash(header['response_header_sha256']) or header['header_id_count']!=1)
                    or header['request_id_origin'] not in {'RESPONSE_HEADER','REQUEST_HEADER','NONE'}
                    or header['request_id_origin']=='RESPONSE_HEADER' and (not _hash(header['response_header_sha256']) or header['request_header_sha256']!=header['response_header_sha256'])
                    or header['request_id_origin']=='REQUEST_HEADER' and (header['header_id_count']!=0 or header['response_header_sha256'] is not None or not _hash(receipt['management_request_id_sha256']) or header['request_header_sha256']!=receipt['management_request_id_sha256'])
                    or header['request_id_origin']=='NONE' and (header['request_header_sha256'] is not None or header['response_header_sha256'] is not None)
                    or type(header['status']) is not int or not 100<=header['status']<=599
                    or header['status']!=receipt['returned_outcome'] or not _int(header['received_monotonic_ns']) or not _int(header['received_wall_ns'])
                    or not receipt['started_ns']<=header['received_monotonic_ns']<=receipt['finished_ns']
                    or any(header[k] is not None and not _hash(header[k]) for k in ('local_endpoint_sha256','peer_endpoint_sha256'))
                    or header['channel_kind'] is None and any(header[k] is not None for k in ('local_endpoint_sha256','peer_endpoint_sha256'))
                    or header['channel_kind'] is not None and (header['channel_kind'] not in {'TCP','TLS'} or any(not _hash(header[k]) for k in ('local_endpoint_sha256','peer_endpoint_sha256')))):
                raise ValueError('C_ROLE_PROBE_HEADER_INVALID')
            complete=header['request_header_sha256'] is not None
    complete=bool(complete and value['monitor_installed'] and counts['calls']==counts['returns'] and counts['open_calls']==0
        and counts['metadata_losses']==0 and counts['function_code_unchanged'])
    return {'receipt':deepcopy(receipt),'recording':deepcopy(value),'source_receipt_closed':complete,'source_sha256':PROBE_SHA256,
        'producer_authenticated':False,'independent_clock_calibrated':False}


class CapturingBase:
    """Per-selected-instance composition; no common class/module replacement."""
    def __init__(self,base,scope,external_probe):
        self._base=base;self.scope=scope;self.external_probe=external_probe;self.receipts=[];self.losses=0
        self.before_external=None;self.external_started=False;self.external_admission_failed=False
    def __getattr__(self,name):return getattr(self._base,name)
    def _call(self,argv,**kwargs):
        external=self.external_probe
        # Trusted engine discovery/control has no Gateway request ID. Keep its
        # original outcomes, but do not invent a new Gateway-ID requirement.
        selected=('--namespace='+external['namespace'] in argv and '--container='+external['container'] in argv
            and 'exec' in argv and argv[argv.index('exec')+1:argv.index('exec')+3]==['-i',external['pod']])
        if selected and '-c' in argv and self.before_external is not None:
            if self.external_admission_failed:raise RuntimeError('C_NATIVE_EXTERNAL_ADMISSION_ALREADY_FAILED')
            if not self.external_started:
                self.external_started=True
                try:self.before_external() # Owned SGLang metadata only, before the original call.
                except BaseException:
                    self.external_admission_failed=True
                    raise
        raw=self._base._call(argv,**kwargs)
        if selected and '-c' in argv and type(raw) is list:
            for row in raw:
                try:
                    v=read_probe_receipt(row.get('sglang_auth_receipt'),self.scope)
                    if v['receipt'] is not None and v['receipt']['logical_id_sha256']!=sha256_hex(row['id'].encode()):raise ValueError()
                    self.receipts.append(v)
                except (KeyError,ValueError,TypeError,AttributeError):self.losses+=1
        return raw


def observed_transport(target,env,*,scope,require_monitor=False,observe_closing_socket=False,**kwargs):
    from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
    validate_scope(scope)
    if scope['engine_version']!=env.engine.version or scope['environment_sha256']!=env.content_sha256 or scope['target_sha256']!=sha256_hex(canonical_json(target)):
        raise ValueError('C_ROLE_PROBE_ENV_TARGET_CHANGED')
    # An additional selected instance: constructor and all dispatch validation
    # are original, including per-batch exact Pod generation checks.
    transport=KubernetesRoutesHTTP(target,env,**kwargs)
    transport.base=CapturingBase(transport.base,deepcopy(scope),deepcopy(transport.binding['external_probe']))
    transport.source=build_program(scope,require_monitor=require_monitor,observe_closing_socket=observe_closing_socket)
    transport.source_sha256=sha256_hex(transport.source.encode())
    return transport


def join_role_gateway_auth(capture_raw,gateway_raw,gateway_prepared,*,env,policy):
    """Exact batch client IDs -> actual source auth returns, never timestamps.

    Separate processes/clocks are retained. This offers evidence to the
    SGLang-specific report; it does not replace original judge conditions.
    """
    from guard.runtime.bounded import strict_json
    from .gateway_auth import read_gateway_auth
    document=strict_json(capture_raw,limit=2*1024**2)
    if (type(document) is not dict or set(document)!={'schema','scope','scope_sha256','transport','receipts','metadata_losses','all_actual_response_ids_captured','producer_authenticated','whole_check_verified'}
            or document['schema']!='guard-sglang-role-response-receipts/1' or document['scope_sha256']!=validate_scope(document['scope'])
            or type(document['receipts']) is not list or len(document['receipts'])>4096 or not _int(document['metadata_losses'])
            or type(document['all_actual_response_ids_captured']) is not bool
            or document['producer_authenticated'] is not False or document['whole_check_verified'] is not False
            or type(document['transport']) is not dict):raise ValueError('C_ROLE_GATEWAY_CAPTURE_REQUIRED')
    s=document['scope'];g=gateway_prepared['scope']
    if any(s[k]!=g[k] for k in ('engine_version','environment_sha256','policy_sha256','plan_sha256','target_sha256','attempt_sha256')):
        raise ValueError('C_ROLE_GATEWAY_ATTEMPT_MISMATCH')
    transport=document['transport']
    if (transport.get('target_sha256')!=s['target_sha256'] or transport.get('probe_source_sha256')!=sha256_hex(build_program(s).encode())
            or type(transport.get('collection_gap')) is not bool or type(transport.get('requests')) is not list
            or len(transport['requests'])>4096):raise ValueError('C_ROLE_GATEWAY_TRANSPORT_CHANGED')
    expected_ids=[];expected_labels={}
    for batch in transport['requests']:
        if (type(batch) is not dict or type(batch.get('request_ids')) is not list or len(batch['request_ids'])>64
                or any(type(rid) is not str or not 0<len(rid)<=512 for rid in batch['request_ids'])
                or batch.get('binding_verified_before_after') is not True):raise ValueError('C_ROLE_GATEWAY_BATCH_BINDING_INCOMPLETE')
        if batch.get('origin')=='kubernetes-external-probe':
            for rid in batch['request_ids']:
                digest=sha256_hex(rid.encode());expected_ids.append(digest)
                # This is the fixed original gateway_matrix ID format, not
                # a principal claim. It must match the actual returned actor.
                label=rid.rsplit('|',1)[-1] if rid.startswith('gw|') else 'functional' if rid.startswith('func|') else None
                if label not in {'general','admin','none','wrong','functional'}:label=None
                if digest in expected_labels and expected_labels[digest]!=label:raise ValueError('C_ROLE_GATEWAY_INPUT_LABEL_AMBIGUOUS')
                expected_labels[digest]=label
    actual_ids=[r.get('receipt',{}).get('logical_id_sha256') for r in document['receipts'] if type(r) is dict and type(r.get('receipt')) is dict]
    from collections import Counter
    matrix_covered=Counter(expected_ids)==Counter(actual_ids)
    review=read_gateway_auth(gateway_raw,gateway_prepared,env=env,policy=policy);bindings=[];unmatched=[];seen=set()
    for row in document['receipts']:
        if type(row) is not dict or 'recording' not in row or read_probe_receipt(row['recording'],s)!=row:raise ValueError('C_ROLE_GATEWAY_RECEIPT_CHANGED')
        receipt=row['receipt'];header=receipt['header'] if receipt else None
        if not row['source_receipt_closed'] or header is None:
            unmatched.append({'logical_id_sha256':receipt['logical_id_sha256'] if receipt else None,'reason':'CLIENT_RESPONSE_ID_OR_RECORDING_INCOMPLETE'});continue
        key=header['request_header_sha256'];matches=[r for r in review['decisions'] if r['request_sha256']==key]
        if len(matches)!=1 or key in seen:
            unmatched.append({'logical_id_sha256':receipt['logical_id_sha256'],'reason':'GATE_DECISION_ABSENT_OR_AMBIGUOUS'});continue
        seen.add(key);decision=matches[0]
        # Equal PID in different namespaces/hosts is not process identity.
        separate=any(receipt['context'][k]!=review['context'][k] for k in ('pid','start_ticks','pid_namespace','boot_sha256'))
        endpoint=bool(decision['request_connection_observed'] and header['peer_endpoint_sha256'] is not None
            and header['peer_endpoint_sha256']==decision['local_endpoint_sha256'])
        bound=bool(review['bounded_accounting_consistent'] and separate and endpoint)
        expected_label=expected_labels.get(receipt['logical_id_sha256'])
        input_match=expected_input_matches(expected_label,decision)
        bindings.append({'logical_id_sha256':receipt['logical_id_sha256'],'request_header_sha256':key,
            'request_id_origin':header['request_id_origin'],'client_context':receipt['context'],'gateway_context':review['context'],
            'client_received_monotonic_ns':header['received_monotonic_ns'],'client_received_wall_ns':header['received_wall_ns'],
            'client_status':header['status'],'source_gate_decision':decision,'distinct_process_context':separate,'same_actual_socket_endpoint':endpoint,
            'expected_input_label':expected_label,'actual_subject_input_matches':input_match,
            'exact_source_pair_correlated':bound,'denial_status_matches':bool(decision['gate_outcome']=='REJECTED' and decision['gate_status']==header['status'])})
    all_bound=bool(matrix_covered and bindings and not unmatched and document['metadata_losses']==0 and not transport['collection_gap']
        and all(b['exact_source_pair_correlated'] for b in bindings))
    approved_inputs=bool(matrix_covered and bindings and not unmatched and all(b['actual_subject_input_matches'] for b in bindings))
    return {'schema':'guard-sglang-role-gateway-auth-join/2','scope_sha256':document['scope_sha256'],
        'capture_original_sha256':sha256_hex(capture_raw),'gateway_original_sha256':sha256_hex(gateway_raw),
        'bindings':bindings,'unmatched':unmatched,'all_captured_logical_requests_covered':matrix_covered,'all_captured_pairs_correlated':all_bound,
        'all_approved_subject_inputs_matched':approved_inputs,
        'original_all_route_coverage_and_effect_rules_still_required':True,'independent_clock_calibrated':False,
        'actual_organizational_issuer_verified':False,'producer_authenticated':False,'whole_check_verified':False}


def expected_input_matches(label,decision):
    """Expected source request label is never treated as actual identity.

    Original functional controls retain their own as_role rules; this only
    verifies they used one approved authenticated subject. General/admin
    security matrix inputs must match the exact distinct approved subject.
    """
    if decision['loaded_auth_state']!='ok' or not decision['approved_config_matches']:return False
    state=decision['auth_result_state'];subject=decision['approved_subject']
    if label in {'general','admin'}:return state=='authenticated' and subject==label
    if label=='functional':return state=='authenticated' and subject in {'general','admin'}
    if label in {'none','wrong'}:
        return state==('missing' if label=='none' else 'invalid') and subject is None and decision['principal_sha256'] is None
    return False
