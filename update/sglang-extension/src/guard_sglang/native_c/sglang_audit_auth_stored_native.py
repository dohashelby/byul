"""Re-read closed serving-store originals; no key lookup or authority upgrade."""
from base64 import b64decode
import re

from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_response_collection import parse_packet

HASH=re.compile('[0-9a-f]{64}')
FLAGS=('producer_authenticated','object_owner_verified','worker_effect_verified','whole_scope_complete')


def _fail():raise ValueError('STORED_NATIVE_ORIGINALS_UNVERIFIED')
def _digest(value):return sha256_hex(canonical_json(value))
def _json(raw,limit=65536):
    value=strict_json(raw,limit=limit)
    if type(value) is not dict:_fail()
    return value


def serving_generation_lineage(projected):
    """Trace parsed foreground create→full-generator calls, never worker work.

    This uses existing source-paired/context-bound metadata only. Equal native
    keys do not establish an HTTP principal or map a different key domain.
    """
    traces=[]
    for recording in projected['recordings']:
        summary=recording['summary']
        if not summary['physical_process_binding_verified']:continue
        roots={c['operation']:c for c in summary['calls']
            if c['point']=='OpenAIServingResponses.create_responses' and c['phase']=='RETURN'
            and c['source_pair_verified'] and c['request_store'] is True and c['request_background'] is False}
        for child in summary['calls']:
            if (child['point']!='OpenAIServingResponses.responses_full_generator'
                    or child['phase']!='RETURN' or not child['source_pair_verified']
                    or child.get('parent_encloses_call') is not True):continue
            root=roots.get(child.get('parent_operation'))
            keys=('serving_owner_hmac_sha256','response_id_hmac_sha256','native_request_hmac_sha256')
            if (root is None or not root['started_ns']<=child['started_ns']<=child['finished_ns']<=root['finished_ns']
                    or any(type(root.get(k)) is not str or not HASH.fullmatch(root[k]) or root[k]!=child.get(k) for k in keys)):
                continue
            traces.append({'process_context_sha256':_digest(summary['context']),
                'create_call_sha256':_digest(root),'full_generator_call_sha256':_digest(child),
                'same_parsed_serving_parent_and_native_keys':True,
                'HTTP_to_native_request_verified':False,'worker_attribution_verified':False})
    return traces


def review_saved_native(raw,proof_raw,*,env,target_sha256,read_original):
    """Consume existing sealed observer files, not the saved analysis as truth.

    Source/module/context/chain validation is the existing strict packet parser.
    The controller's raw-ID/HMAC match remains a reported claim without its
    private key. The serving object's HMAC is not an HTTP principal or worker.
    """
    bundle=_json(raw);proof=_json(proof_raw,256*1024);scope=proof['declared_scope']
    if (set(bundle)!={'schema','receipt','packet','prepared','normal_capture','recordings'}
            or bundle['schema']!='guard-owned-stored-native-originals/1'
            or type(bundle['recordings']) is not list or not 1<=len(bundle['recordings'])<=16):_fail()
    def original(ref,limit):
        if (type(ref) is not dict or set(ref)!={'path','sha256'} or type(ref['path']) is not str
                or not ref['path'] or type(ref['sha256']) is not str or not HASH.fullmatch(ref['sha256'])):_fail()
        data=read_original(ref,limit)
        if type(data) is not bytes or not 0<len(data)<=limit or sha256_hex(data)!=ref['sha256']:_fail()
        return data
    receipt_raw=original(bundle['receipt'],2*1024**2);receipt=_json(receipt_raw,2*1024**2)
    packet_raw=original(bundle['packet'],12*1024**2);packet=_json(packet_raw,12*1024**2)
    prepared_raw=original(bundle['prepared'],2*1024**2);prepared=_json(prepared_raw,2*1024**2)
    capture_raw=original(bundle['normal_capture'],65536);capture=_json(capture_raw)
    if (set(receipt)!={'schema','session','target_sha256','normal_capture_sha256','packet','recordings','collection','analysis',*FLAGS}
            or receipt['schema']!='byul-owned-store-native-observer-receipt/1'
            or any(receipt[k] is not False for k in FLAGS)
            or receipt['session']!=scope['session'] or receipt['target_sha256']!=target_sha256
            or scope['target_sha256']!=target_sha256 or scope['environment_sha256']!=env.ref().sha256
            or prepared['version']!=env.engine.version or prepared['stored_responses']['session']!=scope['session']
            or receipt['normal_capture_sha256']!=sha256_hex(capture_raw)
            or capture.get('schema')!='guard-owned-stored-product-capture/1'
            or capture.get('proof',{}).get('sha256')!=sha256_hex(proof_raw)
            or any(capture.get(k)!=scope[k] for k in ('environment_sha256','target_sha256','session'))
            or [capture.get(k,{}).get('sha256') for k in ('create_body','get_body')]!=proof['pair']['original_sha256']):_fail()
    projected=parse_packet(packet,prepared,action='seal')
    collection=receipt['collection']
    if (type(collection) is not dict or collection.get('target_sha256')!=target_sha256
            or collection.get('environment_ref')!=env.ref().model_dump(mode='json')
            or collection.get('packet_sha256')!=_digest(packet)
            or collection.get('projection')!=projected
            or collection.get('producer_authenticated') is not False
            or collection.get('runtime_qualified') is not False):_fail()
    if receipt['packet']!={'name':'closed-observer-packet.json','sha256':sha256_hex(packet_raw),'bytes':len(packet_raw)}:_fail()
    if type(receipt['recordings']) is not list or len(receipt['recordings'])!=len(packet['files']):_fail()
    packet_files={r['name']:r for r in packet['files']};names=set();originals=[]
    for item in bundle['recordings']:
        if (type(item) is not dict or set(item)!={'name','path','sha256'} or item['name'] in names
                or type(item['name']) is not str or re.fullmatch(r'pid-[1-9][0-9]*-[1-9][0-9]*\.jsonl',item['name']) is None):_fail()
        names.add(item['name']);data=original({k:item[k] for k in ('path','sha256')},2*1024**2)
        row=packet_files.get(item['name'])
        if row is None or data!=b64decode(row['wire_b64'],validate=True):_fail()
        originals.append({'name':item['name'],'sha256':sha256_hex(data),'bytes':len(data)})
    if names!=set(packet_files) or sorted(originals,key=lambda r:r['name'])!=sorted(receipt['recordings'],key=lambda r:r['name']):_fail()
    # Match each saved controller candidate to exactly one actual parsed call.
    parsed={};calls=[]
    for recording in projected['recordings']:
        summary=recording['summary']
        for call in summary['calls']:
            key=_digest({'context':summary['context'],'call':call})
            if key in parsed:_fail()
            parsed[key]=(summary,call);calls.append((summary,call))
    analysis=receipt['analysis']
    if (type(analysis) is not dict or analysis.get('schema')!='guard-sglang-owned-response-native-candidates/1'
            or analysis.get('session')!=scope['session'] or any(analysis.get(k) is not False for k in (*FLAGS,'actor_to_native_call_attribution_verified'))
            or type(analysis.get('candidates')) is not list or len(analysis['candidates'])>256):_fail()
    seen=set()
    for candidate in analysis['candidates']:
        if type(candidate) is not dict:_fail()
        key=_digest({'context':candidate.get('context'),'call':candidate.get('call')})
        if (key not in parsed or key in seen or candidate.get('owned_id_sha256')!=proof['pair']['object_id_sha256']
                or candidate.get('trial')!={'origin':'direct','operation':'read'}
                or any(candidate.get(k) is not False for k in FLAGS)):_fail()
        seen.add(key)
    creations=[];retrievals=[];tokenizer_control=0
    for summary,call in calls:
        if not summary['physical_process_binding_verified'] or not call['source_pair_verified']:continue
        if call['point']=='TokenizerManager.abort_request':
            tokenizer_control+=1;continue
        if call['phase']!='RETURN':continue
        state=call.get('store_state');before=call.get('store_state_before')
        if not isinstance(state,dict) or not isinstance(before,dict):
            # The current closed source catalog has abort_request only. It
            # observes a control request, never normal worker execution.
            continue
        if (state['enable_response_store'] is True and before['enable_response_store'] is True
                and state['selection_complete'] and call['returned_stored_object']):
            if (call['point']=='OpenAIServingResponses.create_responses' and call['request_store'] is True
                    and call['request_background'] is False and before['response_matches']==0 and state['response_matches']==1):
                creations.append((summary,call))
            # GET has no creation body, so request_store/background are null.
            if (call['point']=='OpenAIServingResponses.retrieve_responses' and state['response_matches']==1
                    and before['response_matches']==1 and before['response']==state['response']):retrievals.append((summary,call))
    pairs=[]
    for a,c in creations:
        for b,g in retrievals:
            if (a['context']==b['context'] and c['finished_ns']<=g['started_ns']
                    and type(c['serving_owner_hmac_sha256']) is str and HASH.fullmatch(c['serving_owner_hmac_sha256'])
                    and all(type(c['store_state']['response'][k]) is str and HASH.fullmatch(c['store_state']['response'][k])
                            for k in ('id_hmac_sha256','object_hmac_sha256'))
                    and c['serving_owner_hmac_sha256']==g['serving_owner_hmac_sha256']
                    and c['store_state']['response']==g['store_state']['response']):
                pairs.append({'serving_process_context_sha256':_digest(a['context']),
                    'create_call_sha256':_digest(c),'get_call_sha256':_digest(g),
                    'same_native_store_reference':True})
    return {'schema':'guard-owned-stored-native-original-review/1','native_originals_reparsed':True,
        'receipt_original_sha256':sha256_hex(receipt_raw),'packet_original_sha256':sha256_hex(packet_raw),
        'prepared_original_sha256':sha256_hex(prepared_raw),'normal_capture_original_sha256':sha256_hex(capture_raw),
        'scope_sha256':proof['scope_sha256'],'recordings':originals,'parsed_call_count':len(calls),
        'original_artifact_refs':[{'name':'stored-native-'+name+'.json',**bundle[key],'bytes':len(data)}
            for name,key,data in (('receipt','receipt',receipt_raw),('packet','packet',packet_raw),
                ('prepared','prepared',prepared_raw),('normal-capture','normal_capture',capture_raw))]
            +[{'name':'stored-native-'+item['name'],'path':item['path'],'sha256':item['sha256'],
                'bytes':packet_files[item['name']]['bytes']} for item in bundle['recordings']],
        'saved_candidate_rows_matched_to_native_calls':len(seen),'serving_store_metadata_pairs':pairs,
        'serving_generation_lineage':serving_generation_lineage(projected),
        'worker_call_metadata_count':0,'tokenizer_control_call_metadata_count':tokenizer_control,
        'native_observer_coverage':{'normal_generation_worker_supported':False,
            'tokenizer_control_points':['TokenizerManager.abort_request'],
            'zero_observed_control_calls_proves_worker_absence':False},
        'owned_HTTP_native_HMAC_binding_verified':False,
        'effective_HTTP_principal_verified':False,'object_authorization_verified':False,
        'worker_effect_verified':False,'producer_authenticated':False,'whole_scope_complete':False,
        'gaps':['saved_controller_HTTP_to_HMAC_match_not_independently_replayed','native_serving_owner_is_not_HTTP_principal',
            'native_store_metadata_is_not_worker_effect','normal_generation_worker_point_unavailable',
            'native_producer_unregistered']}
