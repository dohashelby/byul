"""Bind owned trial IDs to response metadata, without principal assertions."""
from pathlib import Path

from guard.collectors.lifecycle import _read_request_binding_key
from guard.models import sha256_hex
from . import sglang_response_sensor as sensor
from .sglang_combined_preparation import validate_session
from .sglang_response_collection import contract as collection_contract


def contract(env, prepared, prepared_path):
    if prepared is None:return None
    validate_session(prepared)
    if prepared.get('stored_responses_integrated') is not True:return None
    selected=prepared['stored_responses']
    raw=_read_request_binding_key(Path(prepared_path).absolute().parent/sensor.KEY_FILE)
    session,key,digest=sensor.decode_key(raw)
    metadata=selected['private_files'][sensor.KEY_FILE]
    if session!=selected['session'] or digest!=metadata['sha256'] or len(raw)!=metadata['bytes']:
        raise ValueError('SGLANG_RESPONSE_CONTROL_KEY_UNVERIFIED')

    def analyze(capture, bindings):
        projection=capture['projection']
        if projection['session']!=session:raise ValueError('SGLANG_RESPONSE_ANALYSIS_SESSION_UNVERIFIED')
        result=[];created=set();expected={sha256_hex(b['owned_id'].encode()) for b in bindings}
        for record in projection['recordings']:
            summary=record['summary']
            if summary['physical_process_binding_verified'] is not True:continue
            for call in summary['calls']:
                if not call['source_pair_verified']:continue
                for binding in bindings:
                    raw_id=binding['owned_id']
                    token=sensor.fingerprint(key,'stored-response-id',raw_id.encode())
                    same=call['response_id_hmac_sha256']==token
                    previous=call['previous_response_id_hmac_sha256']==token
                    if not (same or previous):continue
                    object_sha=sha256_hex(raw_id.encode())
                    if (same and call['point']=='OpenAIServingResponses.create_responses' and call['phase']=='RETURN'
                            and call['returned_stored_object'] and call['store_state']['selection_complete']
                            and call['store_state']['response']['id_hmac_sha256']==token):created.add(object_sha)
                    result.append({'trial':{k:v for k,v in binding.items() if k!='owned_id'},
                        'owned_id_sha256':object_sha,'response_id_matches':same,'previous_id_matches':previous,
                        'context':summary['context'],'call':call,'producer_authenticated':False,
                        'object_owner_verified':False,'worker_effect_verified':False,'whole_scope_complete':False})
        return {'schema':'guard-sglang-owned-response-native-candidates/1','session':session,'candidates':result,
            'created_object_count':len(expected),'native_store_creation_observed_count':len(created),
            'unobserved_created_object_sha256':sorted(expected-created),
            'actor_to_native_call_attribution_verified':False,'producer_authenticated':False,
            'object_owner_verified':False,'worker_effect_verified':False,'whole_scope_complete':False}

    return {'collection':collection_contract(env,prepared,'seal'),'analyze':analyze}
