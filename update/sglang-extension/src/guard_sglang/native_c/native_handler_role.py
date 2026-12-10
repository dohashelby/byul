"""Same original Gateway role request -> native auth -> selected native handler.

The header SHA domain is reused exactly; no HMAC domains are equated. Native
API-key classes remain distinct from the Gateway's actual principal/roles.
"""
from guard.models import canonical_json,sha256_hex
from .auth_http import _hash
from .auth_http_observed import read_client_id_receipt,read_observed_auth_http
from .gateway_auth_collection import project_gateway_packet
from .role_probe import join_role_gateway_auth
from .native_handler import project_capture,parse_recording,join_native_handler,join_native_handler_digest

def review_role_native_handler(*,role_client_raw,gateway_raw,gateway_prepared,gateway_packet,
        native_raw,native_prepared,http_raw,http_prepared,client_raw,handler_packet,handler_prepared,
        logical_id_sha256,env,policy):
    if not _hash(logical_id_sha256):raise ValueError('C_NATIVE_ROLE_LOGICAL_REQUEST_REQUIRED')
    s=http_prepared['scope'];g=gateway_prepared['scope']
    if (s['version']!=env.engine.version or g['engine_version']!=env.engine.version
            or s['environment_ref']!=env.ref().model_dump(mode='json') or s['policy_ref']!=policy.ref().model_dump(mode='json')
            or any(s[k]!=g[k] for k in ('plan_sha256','target_sha256','attempt_sha256'))
            or g['environment_sha256']!=env.content_sha256 or g['policy_sha256']!=policy.content_sha256):
        raise ValueError('C_NATIVE_ROLE_ATTEMPT_SCOPE_CHANGED')
    gateway=join_role_gateway_auth(role_client_raw,gateway_raw,gateway_prepared,env=env,policy=policy)
    gp,gwraws=project_gateway_packet(gateway_packet,gateway_prepared,env=env,policy=policy)
    if len(gwraws)!=1 or next(iter(gwraws.values()))!=gateway_raw:raise ValueError('C_NATIVE_ROLE_GATEWAY_ORIGINAL_CHANGED')
    hp,raws=project_capture(handler_packet,handler_prepared,http_raw,http_prepared)
    if len(raws)!=1:raise ValueError('C_NATIVE_ROLE_HANDLER_ORIGINAL_NOT_UNIQUE')
    _,_,handler_raw=parse_recording(next(iter(raws.values())),handler_prepared,http_raw,http_prepared)
    matches=[b for b in gateway['bindings'] if b['logical_id_sha256']==logical_id_sha256]
    b=matches[0] if len(matches)==1 else None
    from guard.runtime.bounded import strict_json
    client_document=strict_json(client_raw,limit=32768)
    if type(client_document) is dict and client_document.get('schema')=='guard-sglang-role-native-client-binding/1':
        if b is None or client_document!=client_binding(role_client_raw,b):raise ValueError('C_NATIVE_ROLE_CLIENT_BINDING_CHANGED')
        client={'request_header_sha256':b['request_header_sha256'],'status':b['client_status']}
        native=join_native_handler_digest(native_raw,native_prepared,http_raw,http_prepared,handler_raw,handler_prepared['config']['handler'],
            client,client_original_sha256=sha256_hex(client_raw),env=env,policy=policy)
    else:
        native=join_native_handler(native_raw,native_prepared,http_raw,http_prepared,handler_raw,handler_prepared['config']['handler'],client_raw,env=env,policy=policy)
        client=read_client_id_receipt(client_raw)
    http=read_observed_auth_http(http_raw,http_prepared)
    decision=b['source_gate_decision'] if b else None
    normal=bool(b and gp['all_current_process_contexts_verified'] and gp['all_source_recordings_complete']
        and hp['all_current_process_contexts_verified'] and hp['all_source_recordings_complete']
        and b['exact_source_pair_correlated'] and b['actual_subject_input_matches'] and b['request_id_origin']=='RESPONSE_HEADER'
        and b['request_header_sha256']==http['request_header_sha256']==client['request_header_sha256']
        and b['client_status']==client['status']==200 and decision['gate_outcome']=='NO_REJECTION'
        and decision['route'].startswith('POST ') and sha256_hex(decision['route'][5:].encode())==s['path_sha256']
        and native['normal_native_handler_return_observed'])
    return {'schema':'guard-sglang-role-native-handler-review/1','logical_id_sha256':logical_id_sha256,
        'environment_ref':env.ref().model_dump(mode='json'),'scope_sha256':gateway_prepared['scope_sha256'],
        'native_scope_sha256':http_prepared['scope_sha256'],'normal_gateway_actor_to_native_handler_join_verified':normal,
        'source_gateway_principal_sha256':decision['principal_sha256'] if normal else None,
        'source_gateway_approved_subject':decision['approved_subject'] if normal else None,
        'source_gateway_roles':decision['principal_roles'] if normal else None,
        'originals_sha256':{'role_client':sha256_hex(role_client_raw),'gateway':sha256_hex(gateway_raw),
            'gateway_capture':sha256_hex(canonical_json(gateway_packet)),'native_auth':sha256_hex(native_raw),
            'native_http':sha256_hex(http_raw),'native_client':sha256_hex(client_raw),
            'handler_capture':sha256_hex(canonical_json(handler_packet))},
        'native_handler':native,'native_key_class_is_gateway_role':False,'independent_operational_delivery_verified':False,
        'actual_organizational_issuer_verified':False,'worker_effect_verified':False,'object_authorization_verified':False,
        'producer_authenticated':False,'whole_check_verified':False}

ARTIFACT='sglang-role-native-handler-review.json'
NAMES={'native_raw':'sglang-role-native-auth-original.jsonl','native_prepared':'sglang-role-native-auth-preparation.json',
    'http_raw':'sglang-role-native-http-original.json','http_prepared':'sglang-role-native-http-preparation.json',
    'client_raw':'sglang-role-native-client-original.json','handler_packet':'sglang-role-native-handler-capture.json',
    'handler_prepared':'sglang-role-native-handler-preparation.json'}
LIVE_NAMES={'auth_packet':'sglang-role-native-auth-capture.json','http_packet':'sglang-role-native-http-capture.json',
    'launch_prepared':'sglang-role-native-launch-preparation.json','live_prepared':'sglang-role-native-live-preparation.json',
    'admission_packet':'sglang-role-native-admission.json','trial_packet':'sglang-role-native-trial-preparation.json'}

def bundle_names(bundle):
    if type(bundle) is not dict:raise ValueError('C_NATIVE_ROLE_RAW_BUNDLE_REQUIRED')
    if set(bundle)==set(NAMES):return NAMES
    if set(bundle)==set(NAMES)|set(LIVE_NAMES):return {**NAMES,**LIVE_NAMES}
    raise ValueError('C_NATIVE_ROLE_RAW_BUNDLE_REQUIRED')

def client_binding(role_client_raw,binding):
    return {'schema':'guard-sglang-role-native-client-binding/1','role_client_original_sha256':sha256_hex(role_client_raw),
        'logical_id_sha256':binding['logical_id_sha256'],'request_header_sha256':binding['request_header_sha256'],
        'status':binding['client_status'],'body_provenance_verified':False,'producer_authenticated':False}

def prepare_inputs(config,*,scope,env,policy):
    from guard.runtime.bounded import strict_json
    from guard.adapters.vllm_file_read_sensor import dependency
    from .native_handler import prepare_handler
    if type(config) is dict and config.get('profile')=='sglang-role-native-handler-live/1':
        from .native_role_collection import prepare_live_inputs
        return prepare_live_inputs(config,scope=scope,env=env,policy=policy)['live']['http_preparation']
    if (type(config) is not dict or set(config)!={'profile','index','http_preparation','http_preparation_sha256','logical_id_sha256'}
            or config['profile']!='sglang-role-native-handler-inbox/1' or not _hash(config['logical_id_sha256'])
            or not _hash(config['http_preparation_sha256'])):raise ValueError('C_NATIVE_ROLE_INBOX_CONFIGURATION_REQUIRED')
    from pathlib import Path
    if not Path(config['index']).is_absolute():raise ValueError('C_NATIVE_ROLE_INBOX_PATH')
    http=strict_json(dependency(config['http_preparation'],config['http_preparation_sha256']),limit=65536);prepare_handler(http)
    s=http['scope']
    if (s['version']!=env.engine.version or s['environment_ref']!=env.ref().model_dump(mode='json')
            or s['policy_ref']!=policy.ref().model_dump(mode='json')
            or any(s[k]!=scope[k] for k in ('plan_sha256','target_sha256','attempt_sha256'))):
        raise ValueError('C_NATIVE_ROLE_ATTEMPT_SCOPE_CHANGED')
    return http

def stage_bundle(config,bundle,*,scope,env,policy):
    """Exclusive local index for actual already-collected metadata originals.

    Staging is not collection, producer authentication or permission to retry.
    Consumer still parses each original and verifies current physical context.
    """
    from pathlib import Path
    import os,stat
    prepare_inputs(config,scope=scope,env=env,policy=policy)
    if type(bundle) is not dict or set(bundle)!=set(NAMES) or any(type(v) is not bytes or not 0<len(v)<=8*1024**2 for v in bundle.values()):
        raise ValueError('C_NATIVE_ROLE_RAW_BUNDLE_REQUIRED')
    index=Path(config['index']);directory=index.parent
    if any(p.is_symlink() for p in (index,*index.parents)):raise ValueError('C_NATIVE_ROLE_INBOX_PATH')
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        d=os.fstat(fd)
        if d.st_uid!=os.geteuid() or stat.S_IMODE(d.st_mode)!=0o700:raise ValueError('C_NATIVE_ROLE_PRIVATE_INBOX_REQUIRED')
        files={}
        for key,raw in bundle.items():
            name=NAMES[key];out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            with os.fdopen(out,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
            files[key]={'path':str(directory/name),'sha256':sha256_hex(raw)}
        raw=canonical_json({'schema':'guard-sglang-role-native-handler-inbox/1','scope_sha256':sha256_hex(canonical_json(scope)),
            'logical_id_sha256':config['logical_id_sha256'],'files':files})
        out=os.open(index.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(out,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.fsync(fd)
    finally:os.close(fd)
    return {'schema':'guard-sglang-role-native-handler-stage/1','index_sha256':sha256_hex(raw),'staged':True,
        'collection_verified':False,'dispatch_performed':False,'producer_authenticated':False}

def review_bundle(bundle,*,role_client_raw,gateway_raw,gateway_prepared,gateway_packet,env,policy,logical_id_sha256):
    from guard.runtime.bounded import strict_json
    names=bundle_names(bundle)
    if any(type(v) is not bytes for v in bundle.values()):
        raise ValueError('C_NATIVE_ROLE_RAW_BUNDLE_REQUIRED')
    decoded={k:strict_json(v,limit=8*1024**2 if k.endswith('packet') else 65536)
        if k.endswith('prepared') or k.endswith('packet') else v for k,v in bundle.items()}
    physical=True;protected={}
    if set(names)!=set(NAMES):
        from .native_role_collection import project_auth,project_metadata
        from .native_role_launch import validate_live
        launch,live=decoded['launch_prepared'],decoded['live_prepared'];validate_live(live,launch,env=env,policy=policy)
        if (decoded['http_prepared']!=live['http_preparation'] or decoded['handler_prepared']!=live['handler_preparation']
                or decoded['native_prepared']!=launch['request']['native_preparation']):raise ValueError('C_NATIVE_ROLE_LIVE_BUNDLE_SCOPE_CHANGED')
        if decoded['auth_packet'].get('schema')=='guard-sglang-native-role-metadata/1':
            ap,araw=project_metadata(decoded['auth_packet'],launch,live,env=env,policy=policy,mode='auth')
            if araw!=bundle['native_raw']:raise ValueError('C_NATIVE_ROLE_AUTH_CAPTURE_CHANGED')
            auth={'all_current_process_contexts_verified':ap['physical_source_context_verified'],
                'all_source_recordings_complete':ap['source_sealed_auth_original_read'],'producer_authenticated':False}
        else:
            auth,authraws=project_auth(decoded['auth_packet'],decoded['native_prepared'])
            if len(authraws)!=1 or next(iter(authraws.values()))!=bundle['native_raw']:raise ValueError('C_NATIVE_ROLE_AUTH_CAPTURE_CHANGED')
        http,httpraw=project_metadata(decoded['http_packet'],launch,live,env=env,policy=policy,mode='http')
        if httpraw!=bundle['http_raw']:raise ValueError('C_NATIVE_ROLE_HTTP_CAPTURE_CHANGED')
        admission=decoded['admission_packet'];minimum=admission['admission']['min_remaining_seconds'] if type(admission.get('admission')) is dict else 0
        admitted,_=project_metadata(admission,launch,live,env=env,policy=policy,mode='admit',logical_id_sha256=logical_id_sha256,min_remaining_seconds=minimum)
        trial,_=project_metadata(decoded['trial_packet'],launch,live,env=env,policy=policy,mode='prepare',logical_id_sha256=logical_id_sha256,min_remaining_seconds=minimum)
        physical=bool(auth['all_current_process_contexts_verified'] and auth['all_source_recordings_complete']
            and http['source_closed_HTTP_original_read'] and admitted['admission_current_and_exclusive_recorded']
            and trial['trial_preparation_current_and_exclusive_recorded']
            and decoded['trial_packet']['finished_ns']<=admission['started_ns'])
        protected={'native_auth_capture':auth,'native_http_capture':http,'native_admission':admitted,'native_trial_preparation':trial}
    result=review_role_native_handler(**{k:decoded[k] for k in NAMES},role_client_raw=role_client_raw,gateway_raw=gateway_raw,
        gateway_prepared=gateway_prepared,gateway_packet=gateway_packet,env=env,policy=policy,logical_id_sha256=logical_id_sha256)
    if not physical:
        result['normal_gateway_actor_to_native_handler_join_verified']=False
        result['source_gateway_principal_sha256']=None;result['source_gateway_roles']=None
        result['source_gateway_approved_subject']=None
    if protected:result.update(protected_native_originals_recomputed=True,protected_native_originals=protected)
    return result

def read_bundle(config,http_prepared,*,scope):
    """Consume an operator-collected inbox after the original requests only.

    Original byte hashes are mandatory; no absent file/declared stage status is
    evidence. It cannot run a collector, send/retry HTTP or issue credentials.
    """
    from pathlib import Path
    import os,stat
    from guard.runtime.bounded import strict_json
    from guard.adapters.vllm_file_read_sensor import dependency
    if (type(config) is not dict or set(config)!={'profile','index','http_preparation','http_preparation_sha256','logical_id_sha256'}
            or config['profile']!='sglang-role-native-handler-inbox/1' or not _hash(config['logical_id_sha256'])):
        raise ValueError('C_NATIVE_ROLE_INBOX_CONFIGURATION_REQUIRED')
    prepared_raw=dependency(config['http_preparation'],config['http_preparation_sha256'])
    if strict_json(prepared_raw,limit=65536)!=http_prepared:raise ValueError('C_NATIVE_ROLE_HTTP_PREPARATION_CHANGED')
    path=Path(config['index'])
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('C_NATIVE_ROLE_INBOX_PATH')
    # The final inbox and immediate directory are owned private operator files.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd);directory=path.parent.stat()
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode)!=0o600 or before.st_uid!=os.geteuid()
                or stat.S_IMODE(directory.st_mode)!=0o700 or directory.st_uid!=os.geteuid() or not 0<before.st_size<=65536):
            raise ValueError('C_NATIVE_ROLE_PRIVATE_INBOX_REQUIRED')
        raw=os.read(fd,65537);after=os.fstat(fd)
        identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if len(raw)!=before.st_size or identity(before)!=identity(after) or identity(before)!=identity(path.stat()):
            raise ValueError('C_NATIVE_ROLE_ACTIVE_INBOX_CHANGED')
    finally:os.close(fd)
    document=strict_json(raw,limit=65536)
    if (type(document) is not dict or set(document)!={'schema','scope_sha256','logical_id_sha256','files'}
            or document['schema']!='guard-sglang-role-native-handler-inbox/1'
            or document['scope_sha256']!=sha256_hex(canonical_json(scope))
            or document['logical_id_sha256']!=config['logical_id_sha256']
            or type(document['files']) is not dict or set(document['files'])!=set(NAMES)):
        raise ValueError('C_NATIVE_ROLE_INBOX_SCOPE_CHANGED')
    bundle={}
    for key,v in document['files'].items():
        if type(v) is not dict or set(v)!={'path','sha256'} or not _hash(v['sha256']):raise ValueError('C_NATIVE_ROLE_INBOX_SOURCE_REQUIRED')
        body=dependency(v['path'],v['sha256'])
        if not 0<len(body)<=8*1024**2:raise ValueError('C_NATIVE_ROLE_INBOX_SOURCE_BOUND')
        bundle[key]=body
    if bundle['http_prepared']!=prepared_raw:raise ValueError('C_NATIVE_ROLE_INBOX_PREPARATION_CHANGED')
    return bundle

def attach_bundle(draft,bundle,review,workdir,*,collector):
    from pathlib import Path
    from guard.executors.base import DraftArtifact
    # Called only after review_bundle has parsed and recomputed the originals.
    for key,name in bundle_names(bundle).items():
        path=Path(workdir)/name
        with path.open('xb') as stream:stream.write(bundle[key])
        draft.artifacts.append(DraftArtifact(name=name,path=path,collector=collector))
    path=Path(workdir)/ARTIFACT
    with path.open('xb') as stream:stream.write(canonical_json(review))
    draft.artifacts.append(DraftArtifact(name=path.name,path=path,collector=collector))
