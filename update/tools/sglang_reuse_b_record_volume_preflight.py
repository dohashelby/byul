"""Pure read-only declaration/mount checks, never a fault authorization.

Only the preferred fresh-Pod disk emptyDir layout is supported here. Opaque
mount roots need a separately reviewed owner proof; no guessed fallback.
"""
import hashlib
import json
from datetime import datetime
from pathlib import PurePosixPath
import re


def _sha(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()


def _path(value):
    if (type(value) is not str or '\0' in value or not value.startswith('/') or '..' in value.split('/')
            or value!=str(PurePosixPath(value))):
        raise ValueError('B_RECORD_VOLUME_PATH_INVALID')
    return value


def _one(values, code):
    if len(values)!=1:raise ValueError(code)
    return values[0]


def verify_static_pod(pod, expected):
    """Compare a current Pod API object with the independently frozen plan."""
    try:
        meta,spec,status=pod['metadata'],pod['spec'],pod['status']
        name=expected['container'];volume=expected['volume'];mount=_path(expected['mount_path']);data=_path(expected['data_dir'])
        subpath=expected.get('sub_path')
        if subpath is not None and (type(subpath) is not str or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}',subpath) is None):
            raise ValueError('B_RECORD_VOLUME_SUBPATH_UNVERIFIED')
        uid=meta['uid']
        if (pod['kind']!='Pod' or pod['apiVersion']!='v1' or meta.get('deletionTimestamp') is not None
                or re.fullmatch(r'[0-9a-f-]{36}',uid) is None or uid!=expected['pod_uid']
                or meta['labels'].get('guard.obs11.trial')!=expected['trial_id']
                or meta['labels'].get('guard.run')!=expected['guard_run']
                or meta['namespace']!=expected['namespace'] or meta['name']!=expected['pod_name']
                or spec['nodeName']!=expected['node_name']
                or status['phase']!='Running' or spec['automountServiceAccountToken'] is not False
                or spec.get('restartPolicy','Always')!=expected['restart_policy']
                or any(spec.get(k,False) is not False for k in ('hostPID','hostIPC','hostNetwork','shareProcessNamespace'))
                or spec.get('ephemeralContainers') or data!=(mount if subpath else mount+'/data')):
            raise ValueError('B_RECORD_VOLUME_POD_SCOPE_UNVERIFIED')
        container=_one([v for v in spec['containers'] if v['name']==name],'B_RECORD_VOLUME_CONTAINER_UNVERIFIED')
        live=_one([v for v in status['containerStatuses'] if v['name']==name],'B_RECORD_VOLUME_GENERATION_UNVERIFIED')
        if (live['restartCount']!=0 or type(live['restartCount']) is not int or live['ready'] is not True
                or not live['state']['running']['startedAt'] or live['imageID']!=expected['image_id']
                or live['state']['running']['startedAt']!=expected['started_at']
                or live['containerID']!=expected['container_id'] or container['image']!=expected['image']
                or container.get('imagePullPolicy')!=expected['image_pull_policy']
                or _sha(container['args'])!=expected['args_sha256']):
            raise ValueError('B_RECORD_VOLUME_GENERATION_UNVERIFIED')
        args=container['args'];indices=[i for i,v in enumerate(args) if v=='--data-dir' or v.startswith('--data-dir=')]
        if len(indices)!=1:raise ValueError('B_RECORD_VOLUME_DATA_DIR_UNVERIFIED')
        i=indices[0];configured=args[i].partition('=')[2] if '=' in args[i] else args[i+1]
        if configured!=data:raise ValueError('B_RECORD_VOLUME_DATA_DIR_UNVERIFIED')
        security={**spec.get('securityContext',{}),**container.get('securityContext',{})}
        if (type(security.get('runAsUser')) is not int or security['runAsUser']<=0
                or security['runAsUser']!=expected['writer_uid'] or security['runAsGroup']!=expected['writer_gid']
                or security.get('runAsNonRoot') is not True or security.get('allowPrivilegeEscalation') is not False
                or security.get('readOnlyRootFilesystem') is not True
                or security.get('capabilities',{}).get('drop')!=['ALL']
                or security.get('capabilities',{}).get('add',[])
                or spec['securityContext'].get('fsGroup')!=expected['writer_gid']):
            raise ValueError('B_RECORD_VOLUME_WRITER_SPEC_UNVERIFIED')
        item=_one([v for v in spec['volumes'] if v['name']==volume],'B_RECORD_VOLUME_NOT_PRIVATE_DISK_EMPTYDIR')
        if (set(item)!={'name','emptyDir'} or item['emptyDir']!={'sizeLimit':expected['size_limit']}):
            raise ValueError('B_RECORD_VOLUME_NOT_PRIVATE_DISK_EMPTYDIR')
        mounts=[(c['name'],v) for c in spec['containers']
            for v in c.get('volumeMounts',[]) if v['name']==volume]
        if (len(mounts)!=1 or mounts[0][0]!=name or mounts[0][1].get('mountPath')!=mount
                or mounts[0][1].get('readOnly',False) is not False
                or mounts[0][1].get('subPath')!=subpath or 'subPathExpr' in mounts[0][1]
                or mounts[0][1].get('mountPropagation','None')!='None'):
            raise ValueError('B_RECORD_VOLUME_MOUNT_ALIAS_UNVERIFIED')
        init_mounts=[(c,v) for c in spec.get('initContainers',[]) for v in c.get('volumeMounts',[]) if v['name']==volume]
        if subpath:
            init,im=_one(init_mounts,'B_RECORD_VOLUME_INIT_UNVERIFIED')
            state=_one([v for v in status.get('initContainerStatuses',[]) if v['name']==init['name']],
                'B_RECORD_VOLUME_INIT_UNVERIFIED')
            ended=state.get('state',{}).get('terminated',{})
            sec={**spec.get('securityContext',{}),**init.get('securityContext',{})}
            if (init['name']!=expected['init_name'] or init['image']!=container['image']
                    or state['imageID']!=live['imageID'] or init.get('imagePullPolicy')!=expected['image_pull_policy']
                    or _sha(init.get('command'))!=expected['init_command_sha256'] or init.get('args')
                    or im!={'name':volume,'mountPath':expected['init_mount_path']}
                    or type(ended.get('exitCode')) is not int or ended['exitCode']!=0
                    or set(state['state'])!={'terminated'} or type(state.get('restartCount')) is not int or state['restartCount']!=0
                    or sec.get('runAsUser')!=expected['writer_uid'] or sec.get('runAsGroup')!=expected['writer_gid']
                    or sec.get('runAsNonRoot') is not True or sec.get('allowPrivilegeEscalation') is not False
                    or sec.get('readOnlyRootFilesystem') is not True or sec.get('capabilities',{}).get('drop')!=['ALL']
                    or sec.get('capabilities',{}).get('add',[])):
                raise ValueError('B_RECORD_VOLUME_INIT_UNVERIFIED')
            try:
                finish=datetime.fromisoformat(ended['finishedAt'].replace('Z','+00:00'))
                start=datetime.fromisoformat(live['state']['running']['startedAt'].replace('Z','+00:00'))
                if finish.utcoffset() is None or start.utcoffset() is None or finish>start:raise ValueError
            except (ValueError,KeyError):
                raise ValueError('B_RECORD_VOLUME_INIT_TIME_UNVERIFIED') from None
        elif init_mounts:
            raise ValueError('B_RECORD_VOLUME_INIT_UNVERIFIED')
        for other in container.get('volumeMounts',[]):
            if other['name']==volume:continue
            p=_path(other['mountPath'])
            if p==data or p.startswith(data+'/'):
                raise ValueError('B_RECORD_VOLUME_DATA_SUBMOUNT_UNVERIFIED')
        return {'static_record_volume_shape_matches':True,'pod_uid':uid,'container_id':live['containerID'],
            'image_id':live['imageID'],'started_at':live['state']['running']['startedAt'],
            'restart_count':0,'volume_name':volume,'mount_path':mount,'data_dir':data,
            'sub_path':subpath,'designated_init_terminated_before_gateway':bool(subpath),
            'current_mount_or_writer_execution_verified':False,'fault_execution_authorized':False}
    except (KeyError,TypeError,IndexError,AttributeError):
        raise ValueError('B_RECORD_VOLUME_POD_INPUT_INVALID') from None


def _unescape(token):
    allowed={'040':' ','011':'\t','012':'\n','134':'\\'}
    if re.search(r'\\(?!040|011|012|134)',token):raise ValueError('B_RECORD_VOLUME_MOUNTINFO_INVALID')
    def convert(match):
        if match[1] not in allowed:raise ValueError('B_RECORD_VOLUME_MOUNTINFO_INVALID')
        return allowed[match[1]]
    return re.sub(r'\\([0-9]{3})',convert,token)


def verify_mountinfo(raw,*,pod_uid,volume_name,mount_path,data_dir,sub_path=None):
    """Check a captured writer mountinfo in its verified mount namespace.

    Returns the observed mount facts only. Capturing process/namespace/source
    authenticity and cross-Pod/host writer census remain main-owned proofs.
    """
    if (type(raw) is not bytes or not 0<len(raw)<=512*1024
            or re.fullmatch(r'[0-9a-f-]{36}',pod_uid) is None
            or type(volume_name) is not str or re.fullmatch(r'[a-z0-9-]{1,63}',volume_name) is None):
        raise ValueError('B_RECORD_VOLUME_MOUNTINFO_INVALID')
    mount_path=_path(mount_path);data_dir=_path(data_dir)
    if sub_path is not None and (type(sub_path) is not str or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}',sub_path) is None):
        raise ValueError('B_RECORD_VOLUME_SUBPATH_UNVERIFIED')
    if data_dir!=(mount_path if sub_path else mount_path+'/data'):raise ValueError('B_RECORD_VOLUME_PATH_INVALID')
    rows=[]
    try:
        lines=raw.decode('utf-8').splitlines()
        if len(lines)>4096:raise ValueError('B_RECORD_VOLUME_MOUNTINFO_INVALID')
        for line in lines:
            left,right=line.split(' - ');a,b=left.split(),right.split()
            if (len(a)<6 or len(b)<3 or not a[0].isdecimal() or not a[1].isdecimal()
                    or re.fullmatch(r'[0-9]+:[0-9]+',a[2]) is None):raise ValueError
            rows.append({'id':int(a[0]),'device':a[2],'root':_path(_unescape(a[3])),
                'point':_path(_unescape(a[4])),'options':a[5].split(','),
                'filesystem':b[0],'superoptions':b[2].split(',')})
    except (UnicodeError,ValueError,IndexError):
        raise ValueError('B_RECORD_VOLUME_MOUNTINFO_INVALID') from None
    if len({r['id'] for r in rows})!=len(rows):
        raise ValueError('B_RECORD_VOLUME_MOUNTINFO_INVALID')
    ancestors=[r for r in rows if r['point']=='/' or data_dir==r['point'] or data_dir.startswith(r['point']+'/')]
    if not ancestors:raise ValueError('B_RECORD_VOLUME_CURRENT_MOUNT_UNVERIFIED')
    selected=max(ancestors,key=lambda r:len(r['point']))
    if (sum(r['point']==selected['point'] for r in rows)!=1
            or selected['point']!=mount_path or 'rw' not in selected['options'] or 'rw' not in selected['superoptions']
            or any(r['id']!=selected['id'] and (r['point']==data_dir or r['point'].startswith(data_dir+'/')) for r in rows)):
        raise ValueError('B_RECORD_VOLUME_CURRENT_MOUNT_UNVERIFIED')
    suffix=f'/pods/{pod_uid}/volumes/kubernetes.io~empty-dir/{volume_name}'
    if sub_path:suffix+='/'+sub_path
    if not selected['root'].endswith(suffix):
        raise ValueError('B_RECORD_VOLUME_ROOT_OWNER_UNPROVEN')
    return {'current_mount_shape_matches':True,'mount_id':selected['id'],'device':selected['device'],
        'root_sha256':hashlib.sha256(selected['root'].encode()).hexdigest(),
        'mount_path':mount_path,'data_dir':data_dir,'filesystem':selected['filesystem'],
        'kernel_Pod_volume_path_matches':True,'independent_host_owner_or_writer_census_verified':False,
        'fault_execution_authorized':False}
