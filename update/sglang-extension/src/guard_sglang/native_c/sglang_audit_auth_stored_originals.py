"""SGLang saved same-owner originals; no HTTP, principal or cleanup invention."""
import re
import csv
import io

from guard.executors.stored_response_contract import stamp
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

_HASH = re.compile('[0-9a-f]{64}')
NORMAL_OPTION = 'owned_normal_originals'
NORMAL_PIN = 'owned_normal_originals_sha256'


def review(proof_raw,batch_raw,*,side,version,environment_sha256,policy_sha256):
    """Bind the R24 normal fixture and its same-version summary without promotion."""
    proof,batch=strict_json(proof_raw,limit=256*1024),strict_json(batch_raw,limit=1024*1024)
    if (side not in {'baseline','candidate'} or type(batch) is not dict
            or type(batch.get('stored_owner_trials')) is not list
            or any(type(v) is not str or not _HASH.fullmatch(v) for v in (environment_sha256,policy_sha256))):
        raise ValueError('C_STORED_ORIGINAL_SCOPE_INVALID')
    selected=[r for r in batch['stored_owner_trials'] if r.get('side')==side and r.get('version')==version]
    if len(selected)!=1 or selected[0].get('proof_sha256')!=sha256_hex(proof_raw):
        raise ValueError('C_STORED_ORIGINAL_PROOF_NOT_UNIQUE')
    trial,=selected
    if (type(proof) is not dict or proof.get('schema')!='guard-sglang-owned-response-fixture-lifetime/1'
            or proof.get('fixture_state')!='DONE' or proof.get('creation_then_own_get_shape_correlated') is not True
            or trial.get('own_create_and_get_observed') is not True or trial.get('whole_scope_verified') is not False
            or any(proof.get(k) is not False for k in ('effective_principal_verified','actual_target_generation_verified',
                'installed_declaration_verified','object_authorization_verified','cleanup_verified','whole_scope_complete'))):
        raise ValueError('C_STORED_ORIGINAL_REPORT_INVALID')
    scope,pair,history=proof.get('declared_scope'),proof.get('pair'),proof.get('history')
    if (type(scope) is not dict or type(pair) is not dict or type(history) is not list
            or scope.get('environment_sha256')!=environment_sha256 or scope.get('decision_sha256')!=policy_sha256
            or scope.get('origin')!='direct' or scope.get('owner_role')!='inference'
            or proof.get('scope_sha256')!=sha256_hex(canonical_json(scope))
            or pair.get('schema')!='guard-sglang-testbed-owned-response-pair/1'
            or pair.get('environment_ref',{}).get('sha256')!=environment_sha256
            or pair.get('owner_principal_sha256')!=scope.get('owner_principal_sha256')
            or pair.get('identity_policy_sha256')!=scope.get('identity_policy_sha256')
            or pair.get('same_response_object_shape_correlated') is not True):
        raise ValueError('C_STORED_ORIGINAL_REPORT_SCOPE_MISMATCH')
    originals=pair.get('original_sha256')
    if (type(originals) is not list or len(originals)!=2
            or any(type(v) is not str or not _HASH.fullmatch(v) for v in originals)
            or [r.get('phase') for r in history]!=['create-planned','create-captured','get-planned','get-captured']
            or history[1].get('original_sha256')!=originals[0] or history[3].get('original_sha256')!=originals[1]):
        raise ValueError('C_STORED_ORIGINAL_HISTORY_INVALID')
    start,end=stamp(scope['validity_start']),stamp(scope['validity_end'])
    times=[stamp(r['at']) for r in history]
    if (not 0<(end-start).total_seconds()<=600 or times!=sorted(times)
            or any(not start<=t<=end for t in times) or stamp(trial['recorded_at'])<times[-1]):
        raise ValueError('C_STORED_ORIGINAL_WINDOW_INVALID')
    for key in ('create','get_own'):
        row=pair.get(key)
        if (type(row) is not dict or row.get('object_shape_verified') is not True
                or row.get('object_id_matches') is not True or row.get('probe_marker')!='owned-original'
                or row.get('object_owner_verified') is not False or row.get('store_effect_verified') is not False):
            raise ValueError('C_STORED_ORIGINAL_SHAPE_INVALID')
    generation=proof.get('owned_pod_generation')
    incomplete=trial.get('summary_kind')=='saved-incomplete-normal-shape-only'
    if (type(generation) is not dict or type(generation.get('pod_uid')) is not str
            or not generation['pod_uid'] or generation['pod_uid']!=trial.get('dedicated_pod_uid')
            or (any(k not in trial or trial[k] is not None for k in ('pod_absent_after','gpu_idle_after')) if incomplete else
                any(type(trial.get(k)) is not bool for k in ('pod_absent_after','gpu_idle_after')))):
        raise ValueError('C_STORED_ORIGINAL_GENERATION_MISMATCH')
    return {'schema':'guard-stored-owner-original-scope-review/1','side':side,'version':version,
        'proof_sha256':sha256_hex(proof_raw),'batch_sha256':sha256_hex(batch_raw),
        'scope_sha256':proof['scope_sha256'],'fixture_scope_and_original_references_correlated':True,
        'summary_pod_reference_correlated':True,'source_reported_pod_absent_after':trial['pod_absent_after'],
        'source_reported_gpu_idle_after':trial['gpu_idle_after'],'body_original_bytes_reverified':False,
        'effective_principal_verified':False,'object_authorization_verified':False,
        'actual_cleanup_verified':False,'whole_scope_complete':False,
        **({'capture_incomplete':True} if incomplete else {}),
        'gaps':['actual_HTTP_principal_and_store_effect_unverified','original_HTTP_bodies_not_re_read',
                'independent_post_cleanup_generation_and_GPU_originals_not_re_read']}


def review_saved_pod_gpu_state(stored_review, proof_raw, state_raw=None, *, state_sha256=None):
    """Locate a saved same-Pod state in the fixture timeline, never infer cleanup.

    R24's existing three-field snapshot has a Pod reference and process count,
    but no Pod-absence result or authenticated capture/clock provenance. A zero
    process count after GET is still not proof of fixture or object disposal.
    This optional review leaves the existing collection CLI/API unchanged.
    """
    if (type(stored_review) is not dict
            or stored_review.get('schema') != 'guard-stored-owner-original-scope-review/1'
            or stored_review.get('fixture_scope_and_original_references_correlated') is not True
            or type(proof_raw) is not bytes or sha256_hex(proof_raw) != stored_review.get('proof_sha256')):
        raise ValueError('C_STORED_STATE_PROOF_BINDING_INVALID')
    result = {'schema': 'guard-stored-owner-saved-state-review/1',
        'proof_sha256': stored_review['proof_sha256'], 'input_missing': state_raw is None,
        'saved_state_sha256': None, 'same_trial_pod_reference': False,
        'timestamp_relative_to_fixture': None, 'gpu_idle_reported': None,
        'pod_absence_verified': False, 'actual_cleanup_verified': False,
        'clock_reference_verified': False, 'producer_authenticated': False,
        'whole_scope_complete': False,
        'gaps': ['post_cleanup_pod_absence_original_missing', 'snapshot_source_and_clock_unverified']}
    if state_raw is None:
        if state_sha256 is not None:
            raise ValueError('C_STORED_STATE_ORIGINAL_PIN_REQUIRED')
        result['gaps'].append('saved_pod_gpu_state_original_missing')
        return result
    if (type(state_raw) is not bytes or not 0 < len(state_raw) <= 16384
            or type(state_sha256) is not str or not _HASH.fullmatch(state_sha256)
            or sha256_hex(state_raw) != state_sha256):
        raise ValueError('C_STORED_STATE_ORIGINAL_PIN_REQUIRED')
    state = strict_json(state_raw, limit=16384)
    proof = strict_json(proof_raw, limit=256*1024)
    if (type(state) is not dict or set(state) != {'engine_pod_uid','observed_at','active_process_count'}
            or type(state['active_process_count']) is not int or state['active_process_count'] < 0
            or type(state['engine_pod_uid']) is not str or not state['engine_pod_uid']
            or state['engine_pod_uid'] != proof.get('owned_pod_generation',{}).get('pod_uid')):
        raise ValueError('C_STORED_STATE_TRIAL_SCOPE_INVALID')
    observed = stamp(state['observed_at'])
    first, last = stamp(proof['history'][0]['at']), stamp(proof['history'][-1]['at'])
    phase = ('before_create' if observed < first else
             'between_create_and_get' if observed < last else 'at_or_after_get')
    result.update(saved_state_sha256=state_sha256, same_trial_pod_reference=True,
        timestamp_relative_to_fixture=phase, gpu_idle_reported=state['active_process_count'] == 0)
    if phase != 'at_or_after_get':
        result['gaps'].append('saved_state_precedes_completed_own_get')
    return result


def review_post_cleanup(bundle_raw, proof_raw, *, read_original):
    """Read separately saved post-cleanup originals, never replace the R24 state.

    The capture envelope must be supplied by the owner. Its source and clock
    declarations are not authenticated by this file reader. No cleanup runs.
    GPU CSV is the saved ``pid,gpu_uuid`` header and rows, not a boolean summary.
    """
    bundle=strict_json(bundle_raw,limit=65536);proof=strict_json(proof_raw,limit=256*1024)
    scope=proof['declared_scope']
    if (type(bundle) is not dict or set(bundle)!={'schema','proof_sha256','environment_sha256',
            'target_sha256','session','pod_uid','gpu_uuid_sha256','source_binding_sha256',
            'cleanup_completed_at','observed_at','pod_list','process_state','gpu_processes'}
            or bundle['schema']!='guard-owned-stored-post-cleanup-originals/1'
            or bundle['proof_sha256']!=sha256_hex(proof_raw)
            or any(bundle[k]!=scope[k] for k in ('environment_sha256','target_sha256','session'))
            or bundle['pod_uid']!=proof['owned_pod_generation']['pod_uid']
            or any(type(bundle[k]) is not str or not _HASH.fullmatch(bundle[k])
                   for k in ('gpu_uuid_sha256','source_binding_sha256'))):
        raise ValueError('STORED_POST_CLEANUP_SCOPE_MISMATCH')
    finished=stamp(proof['history'][-1]['at']);cleaned=stamp(bundle['cleanup_completed_at'])
    observed=stamp(bundle['observed_at'])
    if not finished<=cleaned<=observed:
        raise ValueError('STORED_POST_CLEANUP_TIME_ORDER_INVALID')
    raw={k:read_original(bundle[k],1024*1024) for k in ('pod_list','process_state','gpu_processes')}
    pods=strict_json(raw['pod_list'],limit=1024*1024)
    state=strict_json(raw['process_state'],limit=16384)
    metadata=pods.get('metadata',{}) if type(pods) is dict else {}
    if (type(pods) is not dict or pods.get('kind')!='PodList' or type(pods.get('items')) is not list
            or type(metadata) is not dict or type(metadata.get('resourceVersion')) is not str
            or not 0<len(metadata['resourceVersion'])<=1024
            or any(type(p) is not dict or p.get('kind')!='Pod'
                   or type(p.get('metadata',{}).get('uid')) is not str for p in pods['items'])
            or type(state) is not dict or set(state)!={'engine_pod_uid','observed_at','active_process_count'}
            or state['engine_pod_uid']!=bundle['pod_uid']
            or type(state['active_process_count']) is not int or state['active_process_count']<0
            or not cleaned<=stamp(state['observed_at'])<=observed):
        raise ValueError('STORED_POST_CLEANUP_STATE_INVALID')
    if (type(metadata.get('continue','')) is not str or metadata.get('continue','')!=''
            or 'remainingItemCount' in metadata and (type(metadata['remainingItemCount']) is not int
                or metadata['remainingItemCount']!=0)):
        raise ValueError('STORED_POST_CLEANUP_LIST_INCOMPLETE')
    rows=list(csv.reader(io.StringIO(raw['gpu_processes'].decode('utf-8'))))
    if (not rows or [v.strip() for v in rows[0]]!=['pid','gpu_uuid'] or len(rows)>513
            or any(len(r)!=2 or not re.fullmatch('[1-9][0-9]{0,9}',r[0].strip())
                   or not re.fullmatch('GPU-[A-Za-z0-9-]{1,96}',r[1].strip()) for r in rows[1:])):
        raise ValueError('STORED_POST_CLEANUP_GPU_CSV_INVALID')
    gpu_pids=[r[0].strip() for r in rows[1:]
        if sha256_hex(r[1].strip().encode())==bundle['gpu_uuid_sha256']]
    return {'schema':'guard-stored-post-cleanup-original-review/1',
        'manifest_sha256':sha256_hex(bundle_raw),'proof_sha256':sha256_hex(proof_raw),
        'originals_sha256':{k:sha256_hex(v) for k,v in raw.items()},
        'source_binding_claim_sha256':bundle['source_binding_sha256'],
        'timestamp_relative_to_fixture':'after_get_and_reported_cleanup',
        'pod_list_snapshot':{'kind':pods['kind'],
            'resource_version_sha256':sha256_hex(metadata['resourceVersion'].encode()),
            'captured_item_count':len(pods['items']),'unpaginated':True,
            'API_source_authenticated':False},
        'pod_uid_absent_in_saved_list':not any(p['metadata']['uid']==bundle['pod_uid'] for p in pods['items']),
        'saved_process_count':state['active_process_count'],'saved_selected_GPU_process_count':len(gpu_pids),
        'source_namespace_node_and_GPU_binding_verified':False,'process_scope_verified':False,
        'clock_reference_verified':False,'actual_cleanup_verified':False,
        'gaps':['capture_envelope_producer_not_authenticated','namespace_node_and_GPU_binding_unverified',
                'process_inventory_scope_unverified','cleanup_action_and_clock_provenance_unverified']}


def read_product_normal(path, pin, *, env, values, target_sha256, read_original=None):
    """Bind a saved owner-only bundle to this exact product execution scope.

    HTTP shape/persistence observations are distinct from native owner/worker
    qualification. Old R24 scopes cannot be replayed into a fresh target/session.
    No request, key lookup or cleanup is performed by this reader. Optional
    archive location resolution never changes the independently checked SHA.
    """
    from .sglang_stored_responses import contract as stored_response_contract
    from guard.adapters.vllm_file_read_sensor import dependency

    if env.engine.name!='sglang':raise ValueError('STORED_NORMAL_ENGINE_SCOPE_INVALID')

    def original(ref, limit):
        if (type(ref) is not dict or set(ref) != {'path','sha256'}
                or type(ref['path']) is not str or not ref['path']
                or type(ref['sha256']) is not str or not _HASH.fullmatch(ref['sha256'])):
            raise ValueError('STORED_NORMAL_ORIGINAL_REFERENCE_INVALID')
        raw = (dependency(ref['path'], ref['sha256']) if read_original is None else read_original(ref,limit))
        if type(raw) is not bytes or not 0 < len(raw) <= limit:
            raise ValueError('STORED_NORMAL_ORIGINAL_SIZE_INVALID')
        if sha256_hex(raw)!=ref['sha256']:
            raise ValueError('STORED_NORMAL_ORIGINAL_BYTES_MISMATCH')
        return raw

    bundle_raw = original({'path':path,'sha256':pin}, 65536)
    bundle = strict_json(bundle_raw, limit=65536)
    fields = {'schema','side','trial_policy','proof','batch','gpu_state','create_body','get_body'}
    source_fields={'installed_source_before_get','source_target'}
    shapes=(fields, fields|{'post_cleanup'}, fields|{'post_cleanup','post_cleanup_source'})
    source_shapes=tuple(s|source_fields for s in shapes)
    allowed=(*shapes,*source_shapes,*(s|{'pre_cleanup_process'} for s in source_shapes))
    allowed=(*allowed,*(s|{'http_capture_receipt'} for s in allowed))
    if (type(bundle) is not dict or set(bundle) not in (*allowed,*(s|{'native_observer'} for s in allowed))
            or bundle['schema'] != 'guard-owned-stored-normal-originals/1'
            or bundle['side'] not in {'baseline','candidate'}):
        raise ValueError('STORED_NORMAL_BUNDLE_INVALID')
    policy_raw = original(bundle['trial_policy'], 128*1024)
    policy = strict_json(policy_raw, limit=128*1024)
    side = bundle['side']
    if (policy.get('schema') != 'byul-owned-environment-s-operating-policy/1'
            or policy['scope']['versions'][side] != env.engine.version
            or policy['scope']['environment_refs'][side]['sha256'] != env.ref().sha256
            or values['stored_environment_sha256'] != env.ref().sha256
            or values['stored_target_sha256'] != target_sha256
            or values['stored_origins'] != ['direct'] or values['stored_operations'] != ['read']):
        raise ValueError('STORED_NORMAL_POLICY_SCOPE_MISMATCH')
    proof_raw, batch_raw = original(bundle['proof'], 256*1024), original(bundle['batch'], 1024*1024)
    saved = review(proof_raw, batch_raw, side=side, version=env.engine.version,
        environment_sha256=env.ref().sha256, policy_sha256=sha256_hex(policy_raw))
    proof = strict_json(proof_raw, limit=256*1024)
    scope, pair = proof['declared_scope'], proof['pair']
    if (scope['target_sha256'] != target_sha256 or scope['session'] != values['stored_session']
            or scope['identity_policy_sha256'] != values['stored_identity_policy_sha256']
            or scope['validity_start'] != values['stored_validity_start']
            or scope['validity_end'] != values['stored_validity_end']):
        raise ValueError('STORED_NORMAL_EXECUTION_SCOPE_MISMATCH')
    saved_source = None
    if 'installed_source_before_get' in bundle:
        saved_source = review_installed_source_before_get(
            original(bundle['installed_source_before_get'],65536),
            original(bundle['source_target'],65536),proof_raw,env=env,target_sha256=target_sha256)
    state_raw = original(bundle['gpu_state'], 16384) if bundle['gpu_state'] is not None else None
    state = review_saved_pod_gpu_state(saved, proof_raw, state_raw,
        state_sha256=bundle['gpu_state']['sha256'] if state_raw is not None else None)
    post_cleanup = None
    post_raw = None
    if bundle.get('post_cleanup') is not None:
        post_raw = original(bundle['post_cleanup'],65536)
        post_cleanup = review_post_cleanup(post_raw,proof_raw,read_original=original)
        if bundle.get('post_cleanup_source') is not None:
            post_cleanup['source_originals'] = review_post_cleanup_source(
                original(bundle['post_cleanup_source'],65536),post_raw,proof_raw,read_original=original)
    elif bundle.get('post_cleanup_source') is not None:
        raise ValueError('STORED_POST_CLEANUP_SOURCE_WITHOUT_CAPTURE')
    incomplete=saved.get('capture_incomplete') is True
    if incomplete and (post_cleanup is not None or bundle.get('post_cleanup_source') is not None):
        raise ValueError('STORED_NORMAL_INCOMPLETE_CLEANUP_CONFLICT')
    pre_process=None
    if 'pre_cleanup_process' in bundle:
        pre_process=review_pre_cleanup_process(original(bundle['pre_cleanup_process'],65536),
            proof_raw,read_original=original)
        if (post_cleanup is not None and 'source_originals' in post_cleanup
                and pre_process['process_original_sha256']!=post_cleanup['source_originals'][
                    'nested_originals_sha256']['process_identity_before']):
            raise ValueError('STORED_PRE_PROCESS_POST_PAIR_MISMATCH')
    body_refs = [bundle['create_body'], bundle['get_body']]
    body_reviewed = False
    if any(ref is not None for ref in body_refs):
        if any(ref is None for ref in body_refs):
            raise ValueError('STORED_NORMAL_HTTP_PAIR_INCOMPLETE')
        raws = [original(ref, 128*1024) for ref in body_refs]
        if [sha256_hex(raw) for raw in raws] != pair['original_sha256']:
            raise ValueError('STORED_NORMAL_HTTP_ORIGINAL_MISMATCH')
        objects = [strict_json(raw, limit=128*1024) for raw in raws]
        model, object_id = objects[0].get('model'), objects[0].get('id')
        if (type(model) is not str or sha256_hex(model.encode()) != scope['api_model_sha256']
                or type(object_id) is not str or sha256_hex(object_id.encode()) != pair['object_id_sha256']):
            raise ValueError('STORED_NORMAL_HTTP_OBJECT_MISMATCH')
        contract = stored_response_contract(env)
        projections = [contract['response_projection'](obj, expected_id=object_id, api_model=model) for obj in objects]
        if (projections != [pair['create'], pair['get_own']]
                or not all(obj['object_shape_verified'] and obj['probe_marker']=='owned-original' for obj in projections)):
            raise ValueError('STORED_NORMAL_HTTP_PROJECTION_MISMATCH')
        body_reviewed = True
    http_receipt=None
    if 'http_capture_receipt' in bundle:
        if not body_reviewed:
            raise ValueError('STORED_HTTP_RECEIPT_BODY_ORIGINALS_REQUIRED')
        http_receipt=review_http_capture_receipt(original(bundle['http_capture_receipt'],65536),proof_raw,
            original_refs={k:bundle[k] for k in ('create_body','get_body')},post_raw=post_raw)
    native=None
    if 'native_observer' in bundle:
        if not body_reviewed:raise ValueError('STORED_NATIVE_HTTP_ORIGINALS_REQUIRED')
        from .sglang_audit_auth_stored_native import review_saved_native
        native_raw=original(bundle['native_observer'],65536)
        native=review_saved_native(native_raw,proof_raw,
            env=env,target_sha256=target_sha256,read_original=original)
    missing = ['effective_HTTP_principal_unverified','native_worker_store_effect_unverified',
               'whole_stored_scope_not_exercised','post_cleanup_provenance_unverified']
    if not body_reviewed:
        missing.append('original_create_get_HTTP_bytes_missing')
    if incomplete:
        missing.append('normal_capture_incomplete_after_GET')
    missing.extend(state['gaps'])
    if post_cleanup is None:
        missing.append('separate_post_cleanup_originals_missing')
    else:
        missing.extend(post_cleanup['gaps'])
        if 'source_originals' in post_cleanup:
            missing.extend(post_cleanup['source_originals']['gaps'])
    if saved_source is not None:
        missing.extend(saved_source['gaps'])
    if pre_process is not None:
        missing.extend(pre_process['gaps'])
    if http_receipt is not None:
        missing.extend(http_receipt['gaps'])
    if native is not None:missing.extend(native['gaps'])
    observed = {
        'stored_trials': [{'origin':'direct','operation':op,'normal_owner_only':True,
            'original_sha256':digest,'HTTP_body_reverified':body_reviewed}
            for op,digest in zip(('create','get-own'),pair['original_sha256'])],
        'stored_objects': [{'object_id_sha256':pair['object_id_sha256'],
            'owner_principal_claim_sha256':scope['owner_principal_sha256'],
            'same_object_shape_correlated':True}],
        'stored_effects': [{'same_create_get_shape_correlated':True,
            'original_HTTP_bytes_reverified':body_reviewed,'worker_effect_verified':False,
            **({'saved_installed_source_assessment':saved_source} if saved_source is not None else {}),
            **({'HTTP_capture_receipt':http_receipt} if http_receipt is not None else {}),
            **({'native_store_observer':native} if native is not None else {})}],
        'stored_cleanup': [{'summary_pod_absent_after':saved['source_reported_pod_absent_after'],
            'summary_gpu_idle_after':saved['source_reported_gpu_idle_after'],
            'saved_state':state,'separate_post_cleanup_originals':post_cleanup,'actual_cleanup_verified':False,
            **({'pre_cleanup_process':pre_process} if pre_process is not None else {})}],
        'stored_missing': sorted(set(missing)), 'stored_conflict_candidates': [],
        'stored_producer_authenticated':False,'stored_object_owner_verified':False,
        'stored_worker_effect_verified':False,'stored_scope_complete':False}
    return {'schema':'guard-owned-stored-product-normal-review/1','bundle_sha256':pin,
        'trial_policy_sha256':sha256_hex(policy_raw),'proof_review':saved,'state_review':state,
        'original_HTTP_bytes_reverified':body_reviewed,'observations':observed,
        **({'saved_installed_source_assessment':saved_source} if saved_source is not None else {}),
        **({'capture_incomplete':True} if incomplete else {}),
        **({'HTTP_capture_receipt_review':http_receipt} if http_receipt is not None else {}),
        **({'native_store_observer_review':native} if native is not None else {}),
        **({'source_original_artifacts':[*native['original_artifact_refs'],
            {'name':'stored-native-originals.json',**bundle['native_observer'],'bytes':len(native_raw)}]}
           if native is not None else {}),
        'whole_scope_complete':False}


def review_http_capture_receipt(raw,proof_raw,*,original_refs,post_raw=None):
    """Join the existing operator-saved receipt; its clock is not an arrival."""
    receipt=strict_json(raw,limit=65536);proof=strict_json(proof_raw,limit=256*1024)
    scope=proof['declared_scope']
    keys={'schema','scope_sha256','session','target_sha256','owner_principal_claim_sha256','saved_at',
        'originals','HTTP_principal_authenticated','store_worker_verified','whole_scope_complete'}
    if (type(receipt) is not dict or set(receipt)!=keys
            or receipt['schema']!='guard-owned-stored-HTTP-original-receipt/1'
            or receipt['scope_sha256']!=proof['scope_sha256']
            or receipt['target_sha256']!=scope['target_sha256'] or receipt['session']!=scope['session']
            or receipt['owner_principal_claim_sha256']!=scope['owner_principal_sha256']
            or receipt['originals']!=original_refs
            or any(receipt[k] is not False for k in ('HTTP_principal_authenticated','store_worker_verified','whole_scope_complete'))):
        raise ValueError('STORED_HTTP_RECEIPT_SCOPE_MISMATCH')
    saved=stamp(receipt['saved_at']);got=stamp(proof['history'][-1]['at'])
    before_cleanup=None
    if post_raw is not None:
        post=strict_json(post_raw,limit=65536)
        before_cleanup=saved<=stamp(post['cleanup_completed_at'])
    gaps=['HTTP_receipt_operator_capture_authority_unverified','HTTP_receipt_independent_clock_and_arrival_unverified']
    if saved<got or before_cleanup is False:gaps.append('HTTP_receipt_reported_wall_clock_order_inconsistent')
    return {'schema':'guard-stored-HTTP-capture-receipt-review/1','receipt_original_sha256':sha256_hex(raw),
        'proof_original_sha256':sha256_hex(proof_raw),'declared_scope_sha256':proof['scope_sha256'],
        'same_session_target_scope_and_original_references':True,
        'reported_saved_at_relative_to_GET':'at_or_after_GET' if saved>=got else 'before_GET',
        'reported_GET_to_save_seconds':(saved-got).total_seconds(),
        'reported_saved_before_cleanup':before_cleanup,
        'independent_arrival_verified':False,'clock_reference_error_seconds':None,
        'source_authenticated':False,'HTTP_principal_authenticated':False,'store_worker_verified':False,
        'whole_scope_complete':False,'gaps':gaps}


def review_pre_cleanup_process(raw,proof_raw,*,read_original):
    """Read main's preserved pre-removal ref without inventing a clock or node."""
    value=strict_json(raw,limit=65536);proof=strict_json(proof_raw,limit=256*1024)
    scope=proof['declared_scope'];generation=proof['owned_pod_generation']
    if (type(value) is not dict or set(value)!={'schema','variant_id','pod_uid','target_sha256','original','before_owner_removal'}
            or value['schema']!='guard-owned-stored-pre-cleanup-process-ref/1'
            or value['variant_id']!=scope['variant_id'] or value['target_sha256']!=scope['target_sha256']
            or value['pod_uid']!=generation['pod_uid'] or value['before_owner_removal'] is not True
            or type(generation.get('container_id')) is not str
            or re.fullmatch('containerd://[0-9a-f]{64}',generation['container_id']) is None):
        raise ValueError('STORED_PRE_PROCESS_SCOPE_MISMATCH')
    process_raw=read_original(value['original'],16384)
    process=strict_json(process_raw,limit=16384)
    container=generation['container_id'].removeprefix('containerd://')
    if (type(process) is not dict or set(process)!={'container_id','pid','start_ticks','cgroup_path','cgroup_inode'}
            or process['container_id']!=container
            or any(type(process[k]) is not int or process[k]<=0 for k in ('pid','start_ticks','cgroup_inode'))
            or type(process['cgroup_path']) is not str or not process['cgroup_path'].startswith('/sys/fs/cgroup/')
            or '..' in process['cgroup_path'].split('/') or container not in process['cgroup_path'].split('/')[-1]):
        raise ValueError('STORED_PRE_PROCESS_ORIGINAL_INVALID')
    return {'schema':'guard-stored-pre-cleanup-process-review/1','manifest_sha256':sha256_hex(raw),
        'process_original_sha256':sha256_hex(process_raw),'proof_original_sha256':sha256_hex(proof_raw),
        'same_proof_target_container_references':True,'before_owner_removal_reported':True,
        'exact_capture_attempt_verified':False,
        'source_authenticated':False,'node_binding_verified':False,'capture_time_verified':False,
        'actual_cleanup_verified':False,'whole_scope_complete':False,
        'gaps':['pre_process_ref_has_no_node_or_clock_capture_fields','pre_process_ref_has_no_proof_or_attempt_digest',
            'pre_process_capture_authority_unverified']}


def validate_installed_assessment(assessment):
    """Validate the existing reported shape before staging or re-reading.

    This is metadata admission, not source inventory/authority verification.
    Keep one strict contract for pre-request inputs and saved original readers.
    """
    if (type(assessment) is not dict or set(assessment)!={'binding_sha256','source_comparison','asset_comparison'}
            or type(assessment['binding_sha256']) is not str or not _HASH.fullmatch(assessment['binding_sha256'])):
        raise ValueError('STORED_SAVED_SOURCE_ASSESSMENT_INVALID')
    src,assets=assessment['source_comparison'],assessment['asset_comparison']
    if (type(src) is not dict or set(src)!={'source_bytes_match','missing','mismatched','inventory_sha256'}
            or src['source_bytes_match'] is not True or src['missing']!=[] or src['mismatched']!=[]
            or type(src['inventory_sha256']) is not str or not _HASH.fullmatch(src['inventory_sha256'])
            or type(assets) is not dict or set(assets)!={'asset_bytes_match','asset_count','private_file_count',
                'private_key_metadata_match','mount_readonly','native_producer_registered','runtime_qualified','inventory_sha256'}
            or any(assets[k] is not True for k in ('asset_bytes_match','private_key_metadata_match','mount_readonly'))
            or any(assets[k] is not False for k in ('native_producer_registered','runtime_qualified'))
            or type(assets['asset_count']) is not int or not 0<assets['asset_count']<=1024
            or type(assets['private_file_count']) is not int or not 0<=assets['private_file_count']<=1024
            or type(assets['inventory_sha256']) is not str or not _HASH.fullmatch(assets['inventory_sha256'])):
        raise ValueError('STORED_SAVED_SOURCE_ASSESSMENT_INVALID')


def review_installed_source_before_get(raw, target_raw, proof_raw, *, env, target_sha256):
    """Re-read the operator's existing verify_sources return, not source bytes.

    Its digest was bound into the fixture declaration before CREATE/GET. The
    summary's reported comparisons do not authenticate its capture, inventories
    or native producer, and are not a current live-source check after teardown.
    """
    installed=strict_json(raw,limit=65536);target=strict_json(target_raw,limit=65536)
    proof=strict_json(proof_raw,limit=256*1024)
    scope,generation=proof['declared_scope'],proof['owned_pod_generation']
    if (type(installed) is not dict or set(installed)!={'binding_sha256','source_comparison','asset_comparison'}
            or sha256_hex(canonical_json(installed))!=scope['declaration_capture_sha256']
            or type(target) is not dict or sha256_hex(canonical_json(target))!=target_sha256
            or scope['target_sha256']!=target_sha256 or scope['environment_sha256']!=env.ref().sha256
            or target.get('environment_ref')!=env.ref().model_dump(mode='json')
            or target.get('schema')!='guard-kubernetes-request-binding-target/1' or target.get('lab') is not False
            or installed['binding_sha256']!=sha256_hex(canonical_json(target['kubernetes']))):
        raise ValueError('STORED_SAVED_SOURCE_SCOPE_MISMATCH')
    engine=target['kubernetes']['engine']
    if (any(engine.get(k)!=generation.get(k) for k in ('pod_uid','container_id'))
            or engine.get('image_id')!=generation.get('engine_image_id')
            or 'node_name' in generation and engine.get('node')!=generation['node_name']):
        raise ValueError('STORED_SAVED_SOURCE_GENERATION_MISMATCH')
    validate_installed_assessment(installed)
    src,assets=installed['source_comparison'],installed['asset_comparison']
    return {'schema':'guard-stored-saved-installed-assessment-review/1',
        'assessment_original_sha256':sha256_hex(raw),'target_original_sha256':sha256_hex(target_raw),
        'assessment_canonical_sha256':sha256_hex(canonical_json(installed)),
        'target_document_sha256':target_sha256,'proof_original_sha256':sha256_hex(proof_raw),
        'binding_reference_sha256':installed['binding_sha256'],
        'source_inventory_reference_sha256':src['inventory_sha256'],
        'asset_inventory_reference_sha256':assets['inventory_sha256'],
        'source_bytes_match_reported':True,'asset_bytes_match_reported':True,
        'reported_phase':'before_fixture_plan','same_declaration_and_generation_references':True,
        'capture_time_verified':False,'capture_authority_verified':False,
        'raw_source_and_asset_inventories_reverified':False,'native_producer_authenticated':False,
        'current_live_source_verification':False,'whole_scope_complete':False,
        'gaps':['saved_source_assessment_capture_authority_unverified',
            'source_inventory_originals_not_re_read','source_capture_time_unverified']}


def review_post_cleanup_source(source_raw, post_raw, proof_raw, *, read_original):
    """Join R36's existing source-binding file and its three exact originals.

    This verifies saved bytes and consistent references only. Source authority,
    live node/GPU ownership, cleanup action and clock calibration remain gaps.
    No path named inside a process/cgroup record is opened by this reader.
    """
    source=strict_json(source_raw,limit=65536);post=strict_json(post_raw,limit=65536)
    proof=strict_json(proof_raw,limit=256*1024)
    generation=proof['owned_pod_generation']
    container=generation.get('container_id')
    keys={'schema','namespace','node_name','pod_uid','container_id_sha256',
        'process_identity_before','process_inventory_after','device_inventory',
        'collector_source_sha256','local_monotonic_ns','observed_clock','independent_clock_calibrated'}
    if (type(source) is not dict or set(source)!=keys
            or source['schema']!='guard-owned-stored-post-cleanup-source/1'
            or sha256_hex(source_raw)!=post['source_binding_sha256']
            or post['proof_sha256']!=sha256_hex(proof_raw)
            or source['namespace']!='serving-lab' or source['pod_uid']!=generation['pod_uid']
            or type(source['node_name']) is not str or not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}',source['node_name'])
            or 'node_name' in generation and generation['node_name']!=source['node_name']
            or type(container) is not str or not re.fullmatch('containerd://[0-9a-f]{64}',container)
            or source['container_id_sha256']!=sha256_hex(container.removeprefix('containerd://').encode())
            or not _HASH.fullmatch(source['collector_source_sha256'])
            or source['observed_clock']!='operator_received_at' or source['independent_clock_calibrated'] is not False):
        raise ValueError('STORED_POST_SOURCE_SCOPE_MISMATCH')
    clock=source['local_monotonic_ns']
    if (type(clock) is not list or len(clock)!=3 or any(type(n) is not int or n<0 for n in clock)
            or clock!=sorted(clock)):
        raise ValueError('STORED_POST_SOURCE_CLOCK_INVALID')
    raw={k:read_original(source[k],16384) for k in
        ('process_identity_before','process_inventory_after','device_inventory')}
    before=strict_json(raw['process_identity_before'],limit=16384)
    after=strict_json(raw['process_inventory_after'],limit=16384)
    state=strict_json(read_original(post['process_state'],16384),limit=16384)
    if (type(before) is not dict or set(before)!={'container_id','pid','start_ticks','cgroup_path','cgroup_inode'}
            or type(after) is not dict or set(after)!={'container_id','cgroup_absent','original_process_present','cgroup_pids'}
            or before['container_id']!=container.removeprefix('containerd://') or after['container_id']!=before['container_id']
            or any(type(before[k]) is not int or before[k]<=0 for k in ('pid','start_ticks','cgroup_inode'))
            or type(before['cgroup_path']) is not str or not before['cgroup_path'].startswith('/sys/fs/cgroup/')
            or '..' in before['cgroup_path'].split('/') or before['container_id'] not in before['cgroup_path'].split('/')[-1]
            or type(after['cgroup_absent']) is not bool or type(after['original_process_present']) is not bool
            or type(after['cgroup_pids']) is not list or len(after['cgroup_pids'])>1024
            or any(type(pid) is not int or pid<=0 for pid in after['cgroup_pids'])
            or len(set(after['cgroup_pids']))!=len(after['cgroup_pids'])
            or state['active_process_count']!=len(after['cgroup_pids'])
            or after['cgroup_absent'] and after['cgroup_pids']):
        raise ValueError('STORED_POST_SOURCE_PROCESS_MISMATCH')
    devices=raw['device_inventory'].decode('ascii').strip().splitlines()
    if (len(devices)!=1 or not re.fullmatch('GPU-[A-Za-z0-9-]{1,96}',devices[0])
            or sha256_hex(devices[0].encode())!=post['gpu_uuid_sha256']):
        raise ValueError('STORED_POST_SOURCE_GPU_MISMATCH')
    return {'schema':'guard-stored-post-cleanup-source-review/1',
        'source_original_sha256':sha256_hex(source_raw),
        'nested_originals_sha256':{k:sha256_hex(v) for k,v in raw.items()},
        'collector_source_claim_sha256':source['collector_source_sha256'],
        'same_proof_generation_and_device_references':True,'saved_monotonic_sequence_consistent':True,
        'operator_local_clock':{'unit':'monotonic_ns','saved_samples':clock,
            'sample_positions':['post_GET_process_binding_return','operator_reports_cleanup_complete','last_post_cleanup_sample'],
            'binding_to_cleanup_elapsed_ns':clock[1]-clock[0],
            'cleanup_to_last_sample_elapsed_ns':clock[2]-clock[1],
            'independent_reference_error_ns':None,'boot_clock_domain_verified':False,
            'independent_arrival_verified':False},
        'original_process_absent_reported':not after['original_process_present'],
        'saved_cgroup_process_count':len(after['cgroup_pids']),
        'source_authenticated':False,'clock_reference_verified':False,'actual_cleanup_verified':False,
        'gaps':['collector_code_and_operator_capture_authority_unverified',
            'live_node_device_and_process_provenance_unverified','independent_clock_reference_unavailable',
            'cleanup_action_original_unverified']}
