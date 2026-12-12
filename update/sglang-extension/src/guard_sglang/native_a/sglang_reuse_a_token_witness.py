"""Private keyed CPU token-sequence witnesses; no token values are exported.

Only exact built-in list/array values already produced by a selected native
source are eligible. Never call a tokenizer, custom iterator, tensor method,
device copy or synchronization. A digest is value provenance, not authority or
proof that a worker/device consumed those values.
"""
from array import array
import hashlib,hmac,struct
from .sglang_reuse_a_send_wait import _hash,canonical_json,sha256_hex
from .sglang_reuse_a_recording_context import _context,_integer

DOMAIN=b'guard-sglang-owned-input-token-sequence/1\0'
MAX_TOKENS=262144


def token_sequence_witness(value,*,key):
    if type(key) is not bytes or len(key)!=32:raise ValueError('SGLANG_TOKEN_WITNESS_KEY_INVALID')
    if type(value) not in (list,array) or len(value)>MAX_TOKENS:return None
    if type(value) is array and value.typecode not in 'bBhHiIlLqQ':return None
    count=len(value);digest=hmac.new(key,DOMAIN+struct.pack('>Q',count),hashlib.sha256)
    # Reject unsupported values before serialization. No sequence or raw token
    # body is retained in the result or fed to logging/exception messages.
    for item in value:
        if type(item) is not int or not -(2**63)<=item<2**63:return None
        digest.update(struct.pack('>q',item))
    if len(value)!=count:return None
    return dict(schema='guard-sglang-owned-token-sequence-witness/1',tokens=count,
        sequence_hmac_sha256=digest.hexdigest(),token_values_retained=False)


def review_token_witness_events(events,*,version,scopes):
    from .sglang_reuse_a_input_sources import release
    from .sglang_reuse_a_input_path_sensor import CHAT,TOKENIZER
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:
        raise ValueError('SGLANG_TOKEN_WITNESS_EVENTS_INVALID')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()};pins=release(version)['sources']
    keys={'schema','version','point','module','source_sha256','code_sha256','source_receipt_sha256',
        'scope_sha256','context','monotonic_ns','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256',
        'operation_sha256','native_request_hmac_sha256','tokens','producer_authenticated','whole_scope_complete',
        'worker_consumption_verified','token_values_retained'}
    points={'OpenAIServingChat._render_and_encode_chat_template':CHAT,'TokenizerManager._create_tokenized_object':TOKENIZER}
    rows=[];operations=set()
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_TOKEN_WITNESS_EVENT_INVALID')
        point=event['point'];scope=selected.get(event['scope_sha256']) if type(event['scope_sha256']) is str else None
        if (type(point) is not str or point not in points or scope is None or event['version']!=version
                or event['schema']!='guard-sglang-owned-token-sequence-event/1' or event['module']!=points[point]
                or event['source_sha256']!=pins[points[point].replace('.','/')+'.py']['sha256']
                or any(not _hash(event[k]) for k in ('source_receipt_sha256','code_sha256','asgi_request_hmac_sha256',
                    'asgi_invocation_hmac_sha256','operation_sha256'))
                or not _context(event['context']) or sha256_hex(canonical_json(event['context']))!=scope['context_sha256']
                or not _integer(event['monotonic_ns'])
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']
                or any(event[k] is not False for k in ('producer_authenticated','whole_scope_complete','worker_consumption_verified','token_values_retained'))
                or event['native_request_hmac_sha256'] is not None and not _hash(event['native_request_hmac_sha256'])
                or point.startswith('OpenAIServingChat.') and (scope['path']!='/v1/chat/completions' or event['native_request_hmac_sha256'] is not None)
                or point.startswith('TokenizerManager.') and event['native_request_hmac_sha256'] is None):
            raise ValueError('SGLANG_TOKEN_WITNESS_EVENT_BINDING_INVALID')
        value=event['tokens']
        if (type(value) is not dict or set(value)!={'schema','tokens','sequence_hmac_sha256','token_values_retained'}
                or value['schema']!='guard-sglang-owned-token-sequence-witness/1'
                or not _integer(value['tokens']) or value['tokens']>MAX_TOKENS
                or not _hash(value['sequence_hmac_sha256']) or value['token_values_retained'] is not False):
            raise ValueError('SGLANG_TOKEN_WITNESS_VALUE_INVALID')
        operation=(sha256_hex(canonical_json(event['context'])),event['operation_sha256'])
        if operation in operations:raise ValueError('SGLANG_TOKEN_WITNESS_OPERATION_REUSED')
        operations.add(operation)
        rows.append(event)
    pairs=[]
    for dto in (r for r in rows if r['native_request_hmac_sha256'] is not None):
        rendered=[r for r in rows if r['native_request_hmac_sha256'] is None
            and all(r[k]==dto[k] for k in ('scope_sha256','context','asgi_request_hmac_sha256',
                'asgi_invocation_hmac_sha256','source_receipt_sha256')) and r['monotonic_ns']<=dto['monotonic_ns']]
        pairs.append(dict(dto=dto,renderers=rendered,unique_renderer=len(rendered)==1,
            same_keyed_token_values=(len(rendered)==1 and rendered[0]['tokens']==dto['tokens']),
            worker_consumption_verified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-owned-token-sequence-review/1',version=version,pairs=pairs,
        producer_authenticated=False,actual_target_qualified=False,worker_consumption_verified=False,whole_scope_complete=False)
