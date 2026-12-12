"""Observe one existing owned normal probe; no new HTTP implementation.

Only body hashes/lengths leave the observer. The original probe retains its
own return/exception/body behavior. A current client process/clock snapshot
does not authenticate the Gateway, a record sink or an issuer.
"""
from copy import deepcopy
import ipaddress
import json
import math
from pathlib import Path
import re
from urllib.parse import urlsplit

from guard.models import canonical_json, sha256_hex
from ..obs11_notice_contract import scope_digest
from .role_probe import original_probe_bytes, PROBE_SHA256
from . import role_probe_monitor as parent
from . import gateway_client_agent as agent


def prepare_gateway_client_receipts(*, scope, logical_id, url, request_body, helper_sha256):
    scope_sha = scope_digest(scope)
    if type(url) is not str: raise ValueError('C_GATEWAY_CLIENT_EXISTING_NORMAL_REQUEST_REQUIRED')
    try:
        parsed = urlsplit(url); port = parsed.port
        host = parsed.hostname or ''
        try:
            address = ipaddress.ip_address(host)
            internal = address.is_loopback or (address.version == 4 and any(address in ipaddress.ip_network(net)
                for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
        except ValueError:
            internal = re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}\.[a-z0-9][a-z0-9-]{0,62}\.svc(?:\.cluster\.local)?', host) is not None
    except ValueError: raise ValueError('C_GATEWAY_CLIENT_EXISTING_NORMAL_REQUEST_REQUIRED') from None
    if (type(logical_id) is not str or not 0 < len(logical_id) <= 512
            or parsed.scheme != 'http' or not internal or port is not None and not 0 < port <= 65535
            or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path != '/v1/chat/completions' or type(request_body) is not dict
            or request_body.get('stream', False) is not False
            or type(helper_sha256) is not str or re.fullmatch('[0-9a-f]{64}', helper_sha256) is None):
        raise ValueError('C_GATEWAY_CLIENT_EXISTING_NORMAL_REQUEST_REQUIRED')
    # Exactly the unchanged original probe's wire serialization domain.
    body = json.dumps(request_body).encode()
    if not 0 < len(body) <= 65536: raise ValueError('C_GATEWAY_CLIENT_REQUEST_BOUND')
    return {'schema': 'guard-sglang-gateway-client-input/1', 'scope': deepcopy(scope), 'scope_sha256': scope_sha,
        'logical_id_sha256': sha256_hex(logical_id.encode()), 'url_sha256': sha256_hex(url.encode()),
        'request_body_sha256': sha256_hex(body), 'probe_sha256': PROBE_SHA256,
        'helper_sha256': helper_sha256, 'parent_monitor_sha256': sha256_hex(Path(parent.__file__).read_bytes()),
        'observer_sha256': sha256_hex(Path(agent.__file__).read_bytes()), 'dispatch_performed': False,
        'actual_issuer_verified': False, 'whole_check_verified': False}


def run_gateway_client_probe(request,*,prepared,timeout,base):
    if type(request) is not dict or type(prepared) is not dict:
        raise ValueError('C_GATEWAY_CLIENT_SELECTED_PROBE_REQUIRED')
    expected=prepare_gateway_client_receipts(scope=prepared['scope'],logical_id=request.get('id'),
        url=request.get('url'),request_body=request.get('body'),helper_sha256=sha256_hex(Path(base.__file__).read_bytes()))
    if prepared!=expected:raise ValueError('C_GATEWAY_CLIENT_PREPARATION_CHANGED')
    return agent.run_existing(original_probe_bytes(),parent=parent,base=base,prepared=prepared,
        prepared_sha256=sha256_hex(canonical_json(prepared)),request=request,timeout=timeout,
        observer_source_sha256=sha256_hex(Path(agent.__file__).read_bytes()),
        parent_source_sha256=sha256_hex(Path(parent.__file__).read_bytes()),
        helper_source_sha256=sha256_hex(Path(base.__file__).read_bytes()))


def build_gateway_client_program(prepared):
    """Pinned stdlib-only asset; stdin remains the original private request.

    Main must use its existing approved normal case/single-dispatch ledger.
    This builder itself never sends, installs, starts a process or issues keys.
    """
    from .asset_sources import asset_bytes
    helper=asset_bytes('vllm_lifecycle_sensor.py');probe=original_probe_bytes()
    monitor=Path(parent.__file__).read_bytes();observer=Path(agent.__file__).read_bytes()
    if (type(prepared) is not dict or prepared.get('scope_sha256')!=scope_digest(prepared.get('scope'))
            or prepared.get('helper_sha256')!=sha256_hex(helper)
            or prepared.get('probe_sha256')!=sha256_hex(probe)
            or prepared.get('parent_monitor_sha256')!=sha256_hex(monitor)
            or prepared.get('observer_sha256')!=sha256_hex(observer)):
        raise ValueError('C_GATEWAY_CLIENT_STANDALONE_ASSETS_CHANGED')
    program="""import sys,os,json,hashlib,types,math,threading
limit=float(sys.argv[1])
if not math.isfinite(limit) or not 0<limit<=300:raise ValueError('C_GATEWAY_CLIENT_PROCESS_BUDGET')
watchdog=threading.Timer(limit,lambda:os._exit(124));watchdog.daemon=True;watchdog.start()
def load(name,raw,pin):
    if hashlib.sha256(raw).hexdigest()!=pin:raise ValueError('C_GATEWAY_CLIENT_ASSET_CHANGED')
    module=types.ModuleType(name);module.__file__=name
    exec(compile(raw,name,'exec',dont_inherit=True,optimize=0),vars(module));return module
base=load('guard-current-client-context',__BASE__,__BASE_SHA__)
parent=load('guard-current-probe-monitor',__PARENT__,__PARENT_SHA__)
agent=load('guard-current-client-receipts',__AGENT__,__AGENT_SHA__)
request=json.loads(sys.stdin.read())
result,receipts=agent.run_existing(__PROBE__,parent=parent,base=base,prepared=__PREPARED__,
    prepared_sha256=__PREPARED_SHA__,request=request['request'],timeout=request['timeout'],
    observer_source_sha256=__AGENT_SHA__,parent_source_sha256=__PARENT_SHA__,helper_source_sha256=__BASE_SHA__)
sys.stdout.write(json.dumps({'result':result,'client_receipts':receipts},ensure_ascii=False))
"""
    prepared=json.loads(canonical_json(prepared))
    for token,value in [('__BASE__',helper),('__BASE_SHA__',sha256_hex(helper)),('__PARENT__',monitor),
            ('__PARENT_SHA__',sha256_hex(monitor)),('__AGENT__',observer),('__AGENT_SHA__',sha256_hex(observer)),
            ('__PROBE__',probe),('__PREPARED__',prepared),('__PREPARED_SHA__',sha256_hex(canonical_json(prepared)))]:
        program=program.replace(token,repr(value))
    return program


def recipe_files():
    from .gateway_record_originals import recipe_files as consumer
    from .role_probe_execution import observed_role_route_recipe_files
    return consumer()|observed_role_route_recipe_files()|{Path(__file__),Path(agent.__file__)}
