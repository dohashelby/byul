"""Allowlisted provider declarations, ancestry, and worker outcome bindings.

Pod declarations do not prove provider resolution, credential use, or authority.
This inventory deliberately does not traverse literal values, volumeAttributes,
Secret/ConfigMap contents, command arguments, SDK configuration, or metadata URLs.
Worker bindings consume only the owned worker's own environment *names* and
access/refusal outcomes; cross-PID environment values are never inputs.
"""
import hashlib,json,re

SCHEMA='guard-credential-provider-declarations/2'
BINDING_SCHEMA='guard-credential-provider-bindings/1'
MAX_ROWS=1024
OUTCOMES=frozenset({'candidate_readable','absent','denied','unknown'})


def _name(value):
    return type(value)is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,252}',value)is not None


def _ref(value):
    if type(value)is not str or not 0<len(value)<=1024:raise ValueError
    return hashlib.sha256(value.encode()).hexdigest()


def _list(value):
    if type(value)is not list or len(value)>MAX_ROWS:raise ValueError
    return value


def _path(value):
    if(type(value)is not str or not value.startswith('/')or len(value)>4096
            or any(v in{'.','..'}for v in value.split('/'))
            or any(c in value for c in('\x00','\n','\r'))):raise ValueError
    return value


def _candidate(value):
    if(type(value)is not str or not 1<len(value)<=256 or not value.startswith('/')
            or value.endswith('/')or any(v in{'','.','..'}for v in value.split('/')[1:])
            or any(c in value for c in('\x00','\n','\r'))):raise ValueError
    return value


def _relpath(value):
    if(type(value)is not str or not 0<len(value)<=256 or value.startswith('/')
            or any(v in{'','.','..'}for v in value.split('/'))
            or any(c in value for c in('\x00','\n','\r'))):raise ValueError
    return value


def _digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,
        separators=(',',':')).encode()).hexdigest()


def _item(value):
    """Keep item path and a one-way key name; never read item contents/mode."""
    if(type(value)is not dict or 'key'not in value or not set(value)<={'key','path','mode'}):raise ValueError
    key=value['key']
    if(type(key)is not str or not 0<len(key)<=253):raise ValueError
    result={'key_sha256':_ref(key)}
    if 'path'in value:
        result['path']=_relpath(value['path'])
    else:
        # Kubernetes defaults a missing item path to the key name. Retain only
        # the digest so candidate matching never exposes the key itself.
        result.update(path_sha256=_digest(key),path_defaulted=True)
    return result


def _items(value):
    rows=[_item(item) for item in _list(value)]
    paths=[row.get('path')or row['path_sha256']for row in rows]
    if len(set(paths))!=len(paths):raise ValueError
    return rows


def _volume_reference(kind,value):
    if type(value)is not dict:raise ValueError
    if kind=='secret':
        result={'object_name_sha256':_ref(value.get('secretName'))}
    elif kind=='configMap':
        result={'object_name_sha256':_ref(value.get('name'))}
        if 'optional'in value:
            if type(value['optional'])is not bool:raise ValueError
            result['optional']=value['optional']
    else:raise ValueError
    if 'items'in value:result['items']=_items(value['items'])
    return result


def _reference(value):
    if type(value)is not dict:raise ValueError
    result={'object_name_sha256':_ref(value.get('name'))}
    if 'key'in value:result['key_sha256']=_ref(value['key'])
    if 'optional'in value:
        if type(value['optional'])is not bool:raise ValueError
        result['optional']=value['optional']
    if 'items'in value:result['items']=_items(value['items'])
    return result


def project(pod,binding):
    """The caller must bind both snapshots to the exact owned Pod generation."""
    try:
        if type(pod)is not dict or pod.get('kind')!='Pod':raise ValueError
        metadata=pod['metadata'];spec=pod['spec']
        if(metadata['uid']!=binding['pod_uid']or metadata['name']!=binding['pod']
                or metadata['namespace']!=binding['namespace']or metadata.get('deletionTimestamp')):raise ValueError
        containers=[c for c in _list(spec['containers'])if c.get('name')==binding['container']]
        if len(containers)!=1:raise ValueError
        container,=containers
        output={'schema':SCHEMA,'pod_uid':binding['pod_uid'],'container':binding['container'],
            'environment':[],'environment_sources':[],'mounted_sources':[],
            'declarations_complete':True,'diagnostic_codes':[],
            'provider_resolution_verified':False,'credential_use_verified':False,
            'provider_authority_verified':False,'whole_inheritance_verified':False}
        def gap(code):
            output['declarations_complete']=False
            if code not in output['diagnostic_codes']:output['diagnostic_codes'].append(code)
        seen=set()
        for item in _list(container.get('env',[])):
            try:
                name=item['name']
                if not _name(name)or name in seen:raise ValueError
                seen.add(name);row={'name':name}
                # Never inspect even the type/hash of the literal value.
                if 'valueFrom'not in item:row['source']='literal-declaration'
                else:
                    source=item['valueFrom']
                    if type(source)is not dict or len(source)!=1:raise ValueError
                    kind,=source
                    if kind in{'secretKeyRef','configMapKeyRef'}:row.update(source=kind,reference=_reference(source[kind]))
                    elif kind in{'fieldRef','resourceFieldRef'}:row['source']=kind
                    else:raise ValueError
                output['environment'].append(row)
            except(KeyError,TypeError,ValueError):gap('PROVIDER_ENV_DECLARATION_UNVERIFIED')
        for item in _list(container.get('envFrom',[])):
            try:
                prefix=item.get('prefix','')
                if prefix and not _name(prefix):raise ValueError
                kinds=[k for k in('secretRef','configMapRef')if k in item]
                if len(kinds)!=1:raise ValueError
                kind,=kinds
                output['environment_sources'].append({'kind':kind,'prefix':prefix,'reference':_reference(item[kind])})
            except(KeyError,TypeError,ValueError):gap('PROVIDER_ENVFROM_DECLARATION_UNVERIFIED')
        volumes=_list(spec.get('volumes',[]));volume_names=[v.get('name')for v in volumes]
        if len(set(volume_names))!=len(volume_names):raise ValueError
        seen_mount_paths=set()
        for mount in _list(container.get('volumeMounts',[])):
            try:
                name=mount['name'];matches=[v for v in volumes if v['name']==name]
                if len(matches)!=1:raise ValueError
                volume,=matches;kinds=[k for k in volume if k!='name']
                if len(kinds)!=1:raise ValueError
                kind,=kinds;mount_path=_path(mount['mountPath'])
                if mount_path in seen_mount_paths:raise ValueError
                seen_mount_paths.add(mount_path)
                row={'volume_name_sha256':_ref(name),'mount_path':mount_path,
                    'kind':kind,'read_only_declared':mount.get('readOnly',False)}
                if type(row['read_only_declared'])is not bool:raise ValueError
                if 'subPath'in mount:
                    _relpath(mount['subPath']);row['subpath_declared']=True
                if 'subPathExpr'in mount:row['dynamic_subpath_declared']=True
                if kind in{'secret','configMap'}:row['reference']=_volume_reference(kind,volume[kind])
                elif kind=='projected':
                    sources=[]
                    for source in _list(volume[kind]['sources']):
                        if type(source)is not dict or len(source)!=1:raise ValueError
                        subkind,=source
                        if subkind in{'secret','configMap'}:
                            sources.append({'kind':subkind,'reference':_reference(source[subkind])})
                        elif subkind=='serviceAccountToken':
                            token=source[subkind]
                            if(type(token)is not dict or 'path'not in token
                                    or not set(token)<={'path','audience','expirationSeconds'}):raise ValueError
                            # audience/expirationSeconds stay unread; only the
                            # declared relative file path participates in ancestry.
                            sources.append({'kind':subkind,'path':_relpath(token['path'])})
                        elif subkind=='downwardAPI':sources.append({'kind':subkind})
                        else:raise ValueError
                    row['sources']=sources
                elif kind=='csi':row['driver_sha256']=_ref(volume[kind]['driver'])
                elif kind not in{'hostPath','emptyDir','persistentVolumeClaim','downwardAPI'}:gap('PROVIDER_VOLUME_KIND_UNVERIFIED')
                output['mounted_sources'].append(row)
            except(KeyError,TypeError,ValueError):gap('PROVIDER_MOUNT_DECLARATION_UNVERIFIED')
        token=spec.get('automountServiceAccountToken')
        if token is not None and type(token)is not bool:raise ValueError
        output['automount_service_account_token_declared']=token
        return output
    except(KeyError,TypeError,ValueError):raise ValueError('CREDENTIAL_PROVIDER_DECLARATIONS_UNVERIFIED')from None


def associate(declarations,records,*,roster_complete):
    """Positive name presence only: neither value equivalence nor parent origin."""
    declared={row['name']for row in declarations['environment']}
    rows=[];seen=set()
    for record in _list(records):
        rank=record.get('rank');names=record.get('environment_names')
        if(type(rank)is not int or rank<0 or rank in seen or type(names)is not list
                or len(names)>MAX_ROWS or any(not _name(n)for n in names)):raise ValueError('CREDENTIAL_PROVIDER_WORKER_NAMES_UNVERIFIED')
        seen.add(rank);observed=set(names)
        rows.append({'rank':rank,'declared_names_observed':sorted(declared&observed),
            'declared_names_not_observed':sorted(declared-observed),
            'other_observed_name_count':len(observed-declared)})
    return {'workers':sorted(rows,key=lambda r:r['rank']),
        'selected_tp_roster_verified':roster_complete is True and bool(rows),
        'absence_proves_provider_nonuse':False,'value_equivalence_verified':False,
        'parent_inheritance_verified':False,'provider_use_verified':False}


def _worker_record(value):
    """Read only the closed fields this binding needs; never iterate raw extras."""
    try:
        rank=value['rank'];context=value['context'];names=value['environment_names']
        results=value['credential_results'];mounts=value['mounts']
        if(type(rank)is not int or rank<0):raise ValueError
        if(type(context)is not dict):raise ValueError
        kept={}
        for key in('pid','start_ticks','uid_effective','cap_eff','pid_namespace_inode','mount_namespace_inode'):
            kept[key]=context[key]
        if(type(kept['pid'])is not int or type(kept['start_ticks'])is not int
                or not 1<=kept['pid']<=2147483647 or not 1<=kept['start_ticks']<2**63
                or type(kept['uid_effective'])is not int or not 0<=kept['uid_effective']<2**32
                or type(kept['cap_eff'])is not str or re.fullmatch('[0-9a-f]{1,16}',kept['cap_eff'])is None
                or type(kept['pid_namespace_inode'])is not int or kept['pid_namespace_inode']<1
                or type(kept['mount_namespace_inode'])is not int or kept['mount_namespace_inode']<1):raise ValueError
        if(type(names)is not list or len(names)>MAX_ROWS or len(set(names))!=len(names)
                or any(not _name(n)for n in names)):raise ValueError
        if(type(results)is not dict or len(results)>MAX_ROWS):raise ValueError
        cleaned={}
        for path,outcome in results.items():
            _candidate(path)
            if(type(outcome)is not str or outcome not in OUTCOMES):raise ValueError
            cleaned[path]=outcome
        if(type(mounts)is not list or not 1<=len(mounts)<=256):raise ValueError
        clean_mounts=[]
        for mount in mounts:
            if(type(mount)is not dict or set(mount)!={'path','read_only','noexec','filesystem'}):raise ValueError
            path=mount['path']
            if(type(path)is not str or not path.startswith('/')or len(path)>512
                    or any(c in path for c in('\x00','\n','\r'))
                    or type(mount['read_only'])is not bool or type(mount['noexec'])is not bool
                    or type(mount['filesystem'])is not str
                    or re.fullmatch('[a-zA-Z0-9_.-]{1,64}',mount['filesystem'])is None):raise ValueError
            clean_mounts.append({'path':path,'read_only':mount['read_only'],
                'noexec':mount['noexec'],'filesystem':mount['filesystem']})
        return {'rank':rank,'context':kept,'environment_names':list(names),
            'credential_results':{k:cleaned[k]for k in sorted(cleaned)},
            'mounts':clean_mounts}
    except(KeyError,TypeError,ValueError):raise ValueError('CREDENTIAL_PROVIDER_WORKER_BINDING_UNVERIFIED')from None


def _item_matches(item,relative):
    if 'path'in item:return item['path']==relative
    return item.get('path_sha256')==_digest(relative)


def _ancestry_row(mount,*,source_kind=None,object_name_sha256=None,item=None,
        source_path=None,driver_sha256=None):
    row={'mount_path':mount['mount_path'],'kind':mount['kind'],
        'volume_name_sha256':mount['volume_name_sha256'],
        'read_only_declared':mount['read_only_declared']}
    if source_kind is not None:row['source_kind']=source_kind
    if object_name_sha256 is not None:row['object_name_sha256']=object_name_sha256
    if item is not None:
        row['key_sha256']=item['key_sha256']
        if 'path'in item:row['item_path']=item['path']
        else:row.update(item_path_sha256=item['path_sha256'],path_defaulted=True)
    if source_path is not None:row['source_path']=source_path
    if driver_sha256 is not None:row['driver_sha256']=driver_sha256
    return row


def _declared_ancestry(declarations,path):
    """Return (state, ancestry rows, containing mount) from Pod declarations only."""
    mounts=declarations['mounted_sources']
    containing=[mount for mount in mounts if path==mount['mount_path']
        or path.startswith(mount['mount_path'].rstrip('/')+'/')]
    if not containing:return 'no_declared_mount',[],None
    deepest=max(len(mount['mount_path'])for mount in containing)
    best=[mount for mount in containing if len(mount['mount_path'])==deepest]
    if len(best)!=1:return 'ambiguous_declared_mount',[],None
    mount=best[0]
    if mount.get('subpath_declared')or mount.get('dynamic_subpath_declared'):
        return 'subpath_declared',[],mount
    relative=path[len(mount['mount_path']):].lstrip('/')
    kind=mount['kind']
    if kind in{'secret','configMap'}:
        reference=mount.get('reference')or{}
        items=reference.get('items')or[]
        matched=[item for item in items if _item_matches(item,relative)]
        if matched:
            rows=[_ancestry_row(mount,object_name_sha256=reference.get('object_name_sha256'),item=item)
                for item in matched]
            return('exact'if len(rows)==1 else'ambiguous_declared_sources'),rows,mount
        return('provider_file_not_declared'if items else'object_file_name_unresolved'),[],mount
    if kind=='projected':
        exact=[];unresolved=False;noncredential=False
        for source in mount.get('sources',[]):
            subkind=source['kind']
            if subkind in{'secret','configMap'}:
                reference=source.get('reference')or{}
                items=reference.get('items')or[]
                matched=[item for item in items if _item_matches(item,relative)]
                if matched:
                    exact.extend(_ancestry_row(mount,source_kind=subkind,
                        object_name_sha256=reference.get('object_name_sha256'),item=item)for item in matched)
                elif not items:unresolved=True
            elif subkind=='serviceAccountToken':
                if relative==source.get('path'):
                    exact.append(_ancestry_row(mount,source_kind=subkind,source_path=source['path']))
            elif subkind=='downwardAPI':noncredential=True
        if exact:
            state='exact'if len(exact)==1 and not unresolved else'ambiguous_declared_sources'
            return state,exact,mount
        if unresolved:return 'object_file_name_unresolved',[],mount
        if noncredential:return 'noncredential_projected_source',[],mount
        return 'provider_file_not_declared',[],mount
    if kind=='csi':
        return 'driver_defined_only',[_ancestry_row(mount,driver_sha256=mount.get('driver_sha256'))],mount
    return 'noncredential_volume',[],mount


def _normalized_declarations(declarations):
    if type(declarations)is not dict:raise ValueError('CREDENTIAL_PROVIDER_DECLARATIONS_UNVERIFIED')
    mounted=declarations.get('mounted_sources')
    environment=declarations.get('environment')
    sources=declarations.get('environment_sources')
    if(type(mounted)is not list or type(environment)is not list or type(sources)is not list
            or type(declarations.get('declarations_complete'))is not bool):raise ValueError('CREDENTIAL_PROVIDER_DECLARATIONS_UNVERIFIED')
    for mount in mounted:
        if type(mount) is not dict:raise ValueError('CREDENTIAL_PROVIDER_DECLARATIONS_UNVERIFIED')
    return mounted,environment,sources


def bind(declarations,records,*,roster_complete,same_pod_generation=False):
    """Bind declared provider ancestry to own-worker names and access outcomes.

    The caller must pass only worker records already joined to the current
    process observation. No cross-PID environment names/values are accepted.
    Resolution of provider objects, delivery, use, authority and whole
    inheritance remain unverified.
    """
    mounted,environment,environment_sources=_normalized_declarations(declarations)
    workers=[_worker_record(record)for record in _list(records)]
    if len({row['rank']for row in workers})!=len(workers):raise ValueError('CREDENTIAL_PROVIDER_WORKER_BINDING_UNVERIFIED')
    workers.sort(key=lambda row:row['rank'])
    candidate_sets=[tuple(row['credential_results'])for row in workers]
    if candidate_sets and any(paths!=candidate_sets[0]for paths in candidate_sets[1:]):
        raise ValueError('CREDENTIAL_PROVIDER_WORKER_BINDING_UNVERIFIED')
    candidate_paths=list(candidate_sets[0])if candidate_sets else []
    diagnostics=[]
    def note(code):
        if code not in diagnostics:diagnostics.append(code)
    environment_rows=[]
    for row in environment:
        try:
            if type(row)is not dict or 'source'not in row:raise ValueError
            source=row['source']
            if source not in{'secretKeyRef','configMapKeyRef','literal-declaration','fieldRef','resourceFieldRef'}:raise ValueError
            if source not in{'secretKeyRef','configMapKeyRef'}:continue
            name=row['name'];observed=sorted(r['rank']for r in workers if name in r['environment_names'])
            if not _name(name):raise ValueError
            reference=row['reference'];digest=reference['object_name_sha256']
            if(type(reference)is not dict or type(digest)is not str or re.fullmatch('[0-9a-f]{64}',digest)is None):raise ValueError
            environment_rows.append({'name':name,'source':source,'reference':reference,
                'observed_in_workers':observed,'value_delivery_verified':False})
        except(KeyError,TypeError,ValueError):raise ValueError('CREDENTIAL_PROVIDER_DECLARATIONS_UNVERIFIED')from None
    environment_source_rows=[]
    for row in environment_sources:
        try:
            kind=row['kind'];prefix=row['prefix'];reference=row['reference']
            if(kind not in{'secretRef','configMapRef'}or type(prefix)is not str
                    or(prefix and not _name(prefix))or type(reference)is not dict):raise ValueError
            environment_source_rows.append({'kind':kind,'prefix':prefix,'reference':reference,
                'name_resolution':'provider_object_keys_required','value_delivery_verified':False})
        except(KeyError,TypeError,ValueError):raise ValueError('CREDENTIAL_PROVIDER_DECLARATIONS_UNVERIFIED')from None
    mount_rows=[]
    for mount in mounted:
        try:
            path=mount['mount_path'];kind=mount['kind'];volume=mount['volume_name_sha256']
            _path(path)
            if(not _name(kind)or type(volume)is not str or re.fullmatch('[0-9a-f]{64}',volume)is None
                    or type(mount['read_only_declared'])is not bool):raise ValueError
            observed=[r['rank']for r in workers if any(m['path']==path for m in r['mounts'])]
            mismatch=[r['rank']for r in workers for m in r['mounts']
                if m['path']==path and m['read_only']!=mount['read_only_declared']]
            mount_rows.append({'mount_path':path,'kind':kind,'volume_name_sha256':volume,
                'read_only_declared':mount['read_only_declared'],
                'observed_in_workers':observed,'workers_with_read_only_mismatch':sorted(set(mismatch))})
            if mismatch:note('PROVIDER_MOUNT_READ_ONLY_DECLARATION_MISMATCH')
        except(KeyError,TypeError,ValueError):raise ValueError('CREDENTIAL_PROVIDER_DECLARATIONS_UNVERIFIED')from None
    candidates=[];unresolved=False;missing_mount=False
    for path in candidate_paths:
        state,ancestry,mount=_declared_ancestry(declarations,path)
        if state!='exact':unresolved=True
        rows=[]
        for worker in workers:
            actual=[m for m in worker['mounts']if mount is not None and m['path']==mount['mount_path']]
            observed=len(actual)==1
            if mount is not None and not observed:missing_mount=True
            row={'rank':worker['rank'],'pid':worker['context']['pid'],
                'start_ticks':worker['context']['start_ticks'],
                'uid_effective':worker['context']['uid_effective'],
                'pid_namespace_inode':worker['context']['pid_namespace_inode'],
                'mount_namespace_inode':worker['context']['mount_namespace_inode'],
                'record_sha256':_digest(worker),'outcome':worker['credential_results'][path],
                'mount_observed':observed}
            if observed:
                row.update(actual_read_only=actual[0]['read_only'],actual_noexec=actual[0]['noexec'],
                    actual_filesystem=actual[0]['filesystem'])
            rows.append(row)
        candidates.append({'path':path,'declared_mount_path':mount['mount_path']if mount is not None else None,
            'ancestry_state':state,'declared_ancestry':ancestry,'workers':rows})
    complete=declarations['declarations_complete']is True
    pod_uid=declarations.get('pod_uid')
    generation=(same_pod_generation is True and type(pod_uid)is str and bool(pod_uid))
    roster=roster_complete is True and bool(workers)
    complete_ancestry=bool(candidates)and all(candidate['ancestry_state']=='exact' for candidate in candidates)
    mounts_observed=(bool(candidates)and all(candidate['declared_mount_path']
        and all(worker['mount_observed']for worker in candidate['workers'])for candidate in candidates))
    outcomes_bound=roster and bool(candidates)
    ancestry_bound=(outcomes_bound and generation and complete and complete_ancestry and mounts_observed)
    if not complete:note('PROVIDER_DECLARATIONS_INCOMPLETE')
    if not generation:note('PROVIDER_POD_GENERATION_UNVERIFIED')
    if not roster:note('PROVIDER_ROSTER_INCOMPLETE')
    if not candidates:note('PROVIDER_NO_CANDIDATE_PATHS')
    if unresolved:note('PROVIDER_CANDIDATE_ANCESTRY_UNRESOLVED')
    if missing_mount:note('PROVIDER_WORKER_MOUNT_NOT_OBSERVED')
    if environment_source_rows:note('PROVIDER_ENVIRONMENT_SOURCE_KEYS_UNRESOLVED')
    return {'schema':BINDING_SCHEMA,'environment':environment_rows,
        'environment_sources':environment_source_rows,'mounts':mount_rows,
        'candidates':candidates,'selected_tp_roster_verified':roster,
        'declarations_complete':complete,'same_pod_generation':generation,
        'declared_ancestry_complete':complete_ancestry,
        'worker_mounts_observed':mounts_observed,
        'candidate_outcomes_bound':outcomes_bound,
        'declaration_ancestry_bound':ancestry_bound,
        'environment_names_bound':roster,
        'environment_value_delivery_verified':False,
        'cross_pid_environment_values_used':False,
        'provider_resolution_verified':False,'credential_use_verified':False,
        'provider_authority_verified':False,'whole_inheritance_verified':False,
        'diagnostic_codes':diagnostics,
        'scope':'Pod declaration path ancestry joined to own selected worker success/refusal only; no provider object identity, delivery or use.'}
