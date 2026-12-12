"""Stdlib-only owned normal probe receipt observer. No packages or issuer."""
import ast,hashlib,http.client,inspect,json,math,threading,time,types
from copy import deepcopy

def digest(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()

def monitor_type(parent):
    class _ClientMonitor(parent.ProbeMonitor):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.before = None; self.body_metadata = {}; self.client_originals = None
            tree = ast.parse(args[1]); fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'probe')
            # This exact next statement runs after read() and before conn.close().
            matches = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                and isinstance(n.value.func, ast.Attribute) and isinstance(n.value.func.value, ast.Name)
                and n.value.func.value.id == 'out' and n.value.func.attr == 'update'
                and any(k.arg == 'body_bytes' for k in n.value.keywords)]
            if len(matches) != 1: raise ValueError('C_GATEWAY_CLIENT_BODY_POINT_CHANGED')
            self.body_line = matches[0]

        def _event(self, phase, code, *, line=None, value=None):
            if self.started and code is self.code and phase == 'CALL':
                self.before = (time.time_ns(), time.monotonic_ns())
            super()._event(phase, code, line=line, value=value)
            if not self.started or code is not self.code or phase != 'HEADER' or line != self.body_line: return
            frame = inspect.currentframe(); cursor = frame.f_back; target = None
            try:
                for _ in range(4):
                    if cursor is None: break
                    if cursor.f_code is code: target = cursor; break
                    cursor = cursor.f_back
                if target is None: raise ValueError()
                local = target.f_locals; entry = self.active.get((threading.get_ident(), id(target)))
                raw, sent, response = local.get('raw'), local.get('data'), local.get('resp')
                if (entry is None or type(raw) is not bytes or type(sent) is not bytes
                        or type(response) is not http.client.HTTPResponse or not response.isclosed()
                        or response.length not in (None, 0) or len(raw) > self.module.MAX_BODY
                        or self.context_provider() != self.context): raise ValueError()
                self.body_metadata[entry['logical_id_sha256']] = {'request_body_sha256': parent.sha(sent),
                    'response_body_sha256': parent.sha(raw), 'response_body_bytes': len(raw),
                    'received_wall_ns': time.time_ns(), 'received_monotonic_ns': time.monotonic_ns()}
            except BaseException: self.losses += 1
            finally: del frame, cursor, target
    return _ClientMonitor

def run_existing(source,*,parent,base,prepared,prepared_sha256,request,timeout,
                 observer_source_sha256,parent_source_sha256,helper_source_sha256):
    if (type(prepared) is not dict or digest(canonical(prepared))!=prepared_sha256
            or prepared.get('observer_sha256')!=observer_source_sha256
            or prepared.get('parent_monitor_sha256')!=parent_source_sha256
            or prepared.get('helper_sha256')!=helper_source_sha256
            or prepared.get('probe_sha256')!=digest(source)
            or type(request) is not dict or request.get('method')!='POST' or request.get('mode') is not None
            or request.get('want_body') is not True or type(request.get('id')) is not str
            or digest(request['id'].encode())!=prepared['logical_id_sha256']
            or type(request.get('url')) is not str or digest(request['url'].encode())!=prepared['url_sha256']
            or type(request.get('body')) is not dict or request['body'].get('stream',False) is not False
            or digest(json.dumps(request['body']).encode())!=prepared['request_body_sha256']
            or type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=300):
        raise ValueError('C_GATEWAY_CLIENT_PRE_DISPATCH_INPUT_CHANGED')
    request=deepcopy(request)
    module = types.ModuleType('_sglang_owned_gateway_client_probe')
    module.__file__ = 'guard-original-owned-gateway-client-probe'
    exec(compile(source, module.__file__, 'exec', dont_inherit=True, optimize=0), vars(module))
    monitor = monitor_type(parent)(module, source, source_sha256=prepared['probe_sha256'],
        context_provider=base._context, scope=prepared['scope'], code_digest=base.code_digest)
    if not monitor.start(): raise ValueError('C_GATEWAY_CLIENT_OBSERVER_UNAVAILABLE_BEFORE_DISPATCH')
    try: result = module.probe(request, float(timeout))
    finally: accounting = monitor.stop()
    logical = prepared['logical_id_sha256']; record = monitor.records.get(logical); body = monitor.body_metadata.get(logical)
    receipt = None
    if (record is not None and body is not None and monitor.before is not None
            and accounting['calls'] == accounting['returns'] == 1 and accounting['open_calls'] == 0
            and accounting['metadata_losses'] == 0 and accounting['function_code_unchanged']
            and base._context() == monitor.context):
        header = record['header']; wall, mono = time.time_ns(), time.monotonic_ns()
        if (header is not None and header['request_id_origin'] == 'RESPONSE_HEADER' and header['header_id_count'] == 1
                and header['status'] == result.get('outcome') == 200
                and body['request_body_sha256'] == prepared['request_body_sha256']
                and monitor.before[0] <= header['received_wall_ns'] <= body['received_wall_ns'] <= wall
                and monitor.before[1] <= header['received_monotonic_ns'] <= body['received_monotonic_ns'] <= mono):
            context = monitor.context; process = {k: context[k] for k in ('pid', 'uid', 'start_ticks')}
            common = {'scope_sha256': prepared['scope_sha256'], 'request_sha256': header['response_header_sha256'],
                'method': 'POST', 'path': '/v1/chat/completions', 'status': 200, 'process': process,
                'producer_source_sha256': prepared['observer_sha256'], 'response_body_sha256': body['response_body_sha256']}
            receipt = {'requester': {**common, 'schema': 'guard-obs11-gateway-request-receipt/1',
                'request_body_sha256': body['request_body_sha256'], 'clock': {'boot_sha256': context['boot_sha256'],
                    'epoch_ns': [monitor.before[0], wall], 'monotonic_ns': [monitor.before[1], mono]}},
                'receiver': {**common, 'schema': 'guard-obs11-gateway-response-receipt/1',
                    'response_body_bytes': body['response_body_bytes'], 'observation': 'http_response_body_received',
                    'clock': {'boot_sha256': context['boot_sha256'],
                        'epoch_ns': [header['received_wall_ns'], body['received_wall_ns']],
                        'monotonic_ns': [header['received_monotonic_ns'], body['received_monotonic_ns']]}}}
    return result, {'schema': 'guard-sglang-gateway-client-receipt-originals/1',
        'preparation_sha256': digest(canonical(prepared)), 'accounting': accounting,
        'receipt_state': 'CLIENT_RECEIPTS_CAPTURED' if receipt else 'NO_COMPLETE_CLIENT_RECEIPTS',
        'receipts': receipt, 'actual_issuer_verified': False, 'independent_clock_calibrated': False,
        'actual_record_sink_verified': False, 'whole_check_verified': False}
