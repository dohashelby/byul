"""Owned Pod/mountinfo fixtures only; no Kubernetes, host or permission action."""
from copy import deepcopy
import hashlib
import json

import pytest

from tools.sglang_reuse_b_record_volume_preflight import verify_static_pod,verify_mountinfo

UID='11111111-2222-3333-4444-555555555555'


def examples():
    args=['mvp','--backend','sglang','--data-dir','/srv/serving/runtime/data','--policy-bundle','/approved']
    expected={'container':'gateway','volume':'journal','mount_path':'/srv/serving/runtime','data_dir':'/srv/serving/runtime/data',
        'pod_uid':UID,'trial_id':'a'*32,'guard_run':'EXAMPLE-RUN','namespace':'EXAMPLE','pod_name':'example-gateway','node_name':'example-existing-control',
        'image_id':'sha256:'+'b'*64,'container_id':'containerd://'+'c'*64,'image':'EXAMPLE@sha256:'+'b'*64,
        'args_sha256':hashlib.sha256(json.dumps(args,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest(),
        'writer_uid':10000,'writer_gid':10000,'size_limit':'128Mi','restart_policy':'Never',
        'started_at':'2026-12-04T00:00:00Z','image_pull_policy':'Never'}
    pod={'apiVersion':'v1','kind':'Pod','metadata':{'uid':UID,'name':expected['pod_name'],'namespace':expected['namespace'],
        'labels':{'guard.obs11.trial':'a'*32,'guard.run':'EXAMPLE-RUN'}},
        'spec':{'nodeName':expected['node_name'],'automountServiceAccountToken':False,'restartPolicy':'Never',
            'securityContext':{'runAsUser':10000,'runAsGroup':10000,'fsGroup':10000,'runAsNonRoot':True},
            'containers':[{'name':'gateway','image':expected['image'],'imagePullPolicy':'Never','args':args,
                'securityContext':{'readOnlyRootFilesystem':True,'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']}},
                'volumeMounts':[{'name':'journal','mountPath':expected['mount_path']},{'name':'source','mountPath':'/srv/serving/runtime/management-access','readOnly':True}]}],
            'volumes':[{'name':'journal','emptyDir':{'sizeLimit':'128Mi'}},{'name':'source','emptyDir':{}}]},
        'status':{'phase':'Running','containerStatuses':[{'name':'gateway','restartCount':0,'ready':True,'imageID':expected['image_id'],
            'containerID':expected['container_id'],'state':{'running':{'startedAt':'2026-12-04T00:00:00Z'}}}]}}
    return pod,expected


def test_fresh_static_private_volume_does_not_authorize_a_live_fault():
    pod,expected=examples();saved=deepcopy((pod,expected))
    result=verify_static_pod(pod,expected)
    assert result['static_record_volume_shape_matches'] and result['fault_execution_authorized'] is False
    assert result['current_mount_or_writer_execution_verified'] is False and (pod,expected)==saved


@pytest.mark.parametrize('kind',['shared-hostpath','other-writer','alias','subpath','hidden-data','root-writer','cap-add','auto-restart','restart','namespace','args','hostpid','deleted'])
def test_static_mismatch_is_not_accepted_as_exclusivity(kind):
    pod,e=examples();c=pod['spec']['containers'][0]
    if kind=='shared-hostpath':pod['spec']['volumes'][0]={'name':'journal','hostPath':{'path':'/shared','type':'Directory'}}
    elif kind=='other-writer':pod['spec']['containers'].append({'name':'other','volumeMounts':[{'name':'journal','mountPath':'/other'}]})
    elif kind=='alias':c['volumeMounts'].append({'name':'journal','mountPath':'/alias'})
    elif kind=='subpath':c['volumeMounts'][0]['subPath']='shared'
    elif kind=='hidden-data':c['volumeMounts'].append({'name':'source','mountPath':e['data_dir']+'/observations.jsonl'})
    elif kind=='root-writer':pod['spec']['securityContext']['runAsUser']=0
    elif kind=='cap-add':c['securityContext']['capabilities']['add']=['DAC_OVERRIDE']
    elif kind=='auto-restart':pod['spec']['restartPolicy']='Always'
    elif kind=='restart':pod['status']['containerStatuses'][0]['restartCount']=1
    elif kind=='namespace':pod['metadata']['namespace']='OTHER'
    elif kind=='args':c['args'].append('--extra')
    elif kind=='hostpid':pod['spec']['hostPID']=True
    else:pod['metadata']['deletionTimestamp']='2026-12-04T00:00:00Z'
    with pytest.raises(ValueError,match='^B_RECORD_VOLUME_'):verify_static_pod(pod,e)


def mountinfo(root=None,extra=''):
    root=root or f'/custom/kubelet/pods/{UID}/volumes/kubernetes.io~empty-dir/journal'
    return ('1 0 0:1 / / rw - overlay overlay rw\n'
        f'42 1 259:1 {root} /srv/serving/runtime rw,relatime - ext4 /dev/EXAMPLE rw\n'+extra).encode()


def assess(raw):
    return verify_mountinfo(raw,pod_uid=UID,volume_name='journal',mount_path='/srv/serving/runtime',data_dir='/srv/serving/runtime/data')


def test_current_mount_root_can_be_matched_but_is_not_independent_writer_or_fault_proof():
    result=assess(mountinfo())
    assert result['current_mount_shape_matches'] and result['kernel_Pod_volume_path_matches']
    assert result['independent_host_owner_or_writer_census_verified'] is result['fault_execution_authorized'] is False


@pytest.mark.parametrize('kind',['foreign-root','opaque-root','readonly','file-overmount','duplicate-mount','bad-escape'])
def test_mount_proof_is_not_guessed_from_path_spelling(kind):
    raw=mountinfo()
    if kind=='foreign-root':raw=mountinfo('/shared/runtime')
    elif kind=='opaque-root':raw=mountinfo('/')
    elif kind=='readonly':raw=raw.replace(b' rw,relatime ',b' ro,relatime ')
    elif kind=='file-overmount':raw=mountinfo(extra='43 42 259:1 /shared/file /srv/serving/runtime/data/observations.jsonl rw - ext4 /dev/EXAMPLE rw\n')
    elif kind=='duplicate-mount':raw=mountinfo(extra='44 1 259:1 /other /srv/serving/runtime rw - ext4 /dev/EXAMPLE rw\n')
    else:raw=raw.replace(b'/custom/',b'/bad\\777/')
    with pytest.raises(ValueError,match='^B_RECORD_VOLUME_'):assess(raw)


def subpath_examples():
    pod,e=examples()
    e.update(volume='runtime-data',mount_path=e['data_dir'],sub_path='obs11-private',
        restart_policy='Always',init_name='obs11-record-dir',init_mount_path='/obs11-volume')
    pod['spec']['restartPolicy']='Always'
    pod['spec']['volumes'][0]['name']=e['volume']
    pod['spec']['containers'][0]['volumeMounts'][0]={'name':e['volume'],'mountPath':e['mount_path'],'subPath':e['sub_path']}
    # Owned declaration fixture. This command is never executed by these tests.
    command=['python3','-I','-S','-c','EXAMPLE: private directory setup, not executed']
    e['init_command_sha256']=hashlib.sha256(json.dumps(command,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
    pod['spec']['initContainers']=[{'name':e['init_name'],'image':e['image'],'imagePullPolicy':'Never','command':command,
        'securityContext':deepcopy(pod['spec']['containers'][0]['securityContext']),
        'volumeMounts':[{'name':e['volume'],'mountPath':e['init_mount_path']}]}]
    pod['status']['initContainerStatuses']=[{'name':e['init_name'],'imageID':e['image_id'],'restartCount':0,
        'state':{'terminated':{'exitCode':0,'finishedAt':'2026-12-03T23:59:59Z'}}}]
    return pod,e


def test_designated_completed_init_and_private_subpath_preserve_deployment_restart_policy():
    pod,e=subpath_examples();before=deepcopy((pod,e))
    result=verify_static_pod(pod,e)
    assert result['designated_init_terminated_before_gateway'] is True
    assert result['sub_path']=='obs11-private' and result['fault_execution_authorized'] is False
    assert result['current_mount_or_writer_execution_verified'] is False and (pod,e)==before


@pytest.mark.parametrize('kind',['missing-init','running-init','failed-init','restart-init','bool-restart','wrong-image',
    'wrong-image-id','wrong-command','late-init','naive-time','wrong-init-mount','other-subpath','subpath-expr',
    'init-capability','init-root','other-init-writer','wrong-start','wrong-pull-policy'])
def test_subpath_requires_pinned_setup_and_current_generation(kind):
    pod,e=subpath_examples();init=pod['spec']['initContainers'][0];state=pod['status']['initContainerStatuses'][0]
    c=pod['spec']['containers'][0]
    if kind=='missing-init':pod['spec']['initContainers']=[]
    elif kind=='running-init':state['state']={'running':{'startedAt':'2026-12-03T23:59:59Z'}}
    elif kind=='failed-init':state['state']['terminated']['exitCode']=1
    elif kind=='restart-init':state['restartCount']=1
    elif kind=='bool-restart':state['restartCount']=False
    elif kind=='wrong-image':init['image']='EXAMPLE-OTHER'
    elif kind=='wrong-image-id':state['imageID']='sha256:'+'e'*64
    elif kind=='wrong-command':init['command'].append('EXAMPLE-OTHER')
    elif kind=='late-init':state['state']['terminated']['finishedAt']='2026-12-04T00:00:01Z'
    elif kind=='naive-time':state['state']['terminated']['finishedAt']='2026-12-03T23:59:59'
    elif kind=='wrong-init-mount':init['volumeMounts'][0]['subPath']='obs11-private'
    elif kind=='other-subpath':c['volumeMounts'][0]['subPath']='other'
    elif kind=='subpath-expr':c['volumeMounts'][0]['subPathExpr']='$(EXAMPLE)'
    elif kind=='init-capability':init['securityContext']['capabilities']['add']=['DAC_OVERRIDE']
    elif kind=='init-root':init['securityContext']['runAsUser']=0
    elif kind=='other-init-writer':pod['spec']['initContainers'].append(deepcopy(init))
    elif kind=='wrong-start':pod['status']['containerStatuses'][0]['state']['running']['startedAt']='2026-12-04T00:00:01Z'
    else:c['imagePullPolicy']='Always'
    with pytest.raises(ValueError,match='^B_RECORD_VOLUME_'):verify_static_pod(pod,e)


def subpath_mountinfo():
    return mountinfo(f'/custom/kubelet/pods/{UID}/volumes/kubernetes.io~empty-dir/runtime-data/obs11-private').replace(
        b' /srv/serving/runtime rw,',b' /srv/serving/runtime/data rw,')


def assess_subpath(raw):
    return verify_mountinfo(raw,pod_uid=UID,volume_name='runtime-data',mount_path='/srv/serving/runtime/data',
        data_dir='/srv/serving/runtime/data',sub_path='obs11-private')


def test_captured_subpath_root_does_not_prove_live_owner_or_other_namespace_writers():
    result=assess_subpath(subpath_mountinfo())
    assert result['kernel_Pod_volume_path_matches'] is True
    assert result['independent_host_owner_or_writer_census_verified'] is result['fault_execution_authorized'] is False


@pytest.mark.parametrize('kind',['other-child','root-only','nested-bind','duplicate-id','relative-subpath'])
def test_subpath_mount_requires_exact_current_root(kind):
    raw=subpath_mountinfo()
    if kind=='other-child':raw=raw.replace(b'/obs11-private ',b'/other ')
    elif kind=='root-only':raw=raw.replace(b'/runtime-data/obs11-private ',b'/runtime-data ')
    elif kind=='nested-bind':raw+=b'43 42 259:1 /shared/file /srv/serving/runtime/data/observations.jsonl rw - ext4 /dev/EXAMPLE rw\n'
    elif kind=='duplicate-id':raw+=b'42 1 259:1 /other /srv/serving/runtime/data/observations.jsonl rw - ext4 /dev/EXAMPLE rw\n'
    else:
        with pytest.raises(ValueError,match='^B_RECORD_VOLUME_'):
            verify_mountinfo(raw,pod_uid=UID,volume_name='runtime-data',mount_path='/srv/serving/runtime/data',
                data_dir='/srv/serving/runtime/data',sub_path='../other')
        return
    with pytest.raises(ValueError,match='^B_RECORD_VOLUME_'):assess_subpath(raw)
