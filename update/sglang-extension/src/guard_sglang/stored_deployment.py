"""Prepare a separate named SGLang store-enabled workload from reviewed inputs."""

from copy import deepcopy
import re

from guard.models import canonical_json, sha256_hex
import yaml


_LABEL='guard.sglang.example/store-trial'
_HOST_DIRS={'cache':'cache','guard-sensor-assets':'assets','guard-sensor-data':'data','guard-profiler-traces':'traces'}


def render_stored_engine_pod(deployment, *, base_raw, overlay, variant_id, run_id, admin_secret, probe_config):
    """Render a single Pod. The caller still owns the volumes and candidate credential provisioning."""
    # The original digest commonly refers to YAML, so the caller supplies the
    # canonical parsed Deployment separately and the exact source to validate.
    if (type(base_raw) is not bytes or not 0<len(base_raw)<=256*1024 or yaml.safe_load(base_raw)!=deployment
            or type(overlay) is not dict or overlay.get('schema')!='guard-sglang-stored-release-input-preview/1'
            or sha256_hex(base_raw)!=overlay.get('base_manifest_sha256')
            or not re.fullmatch('sglang-store-[a-z0-9-]{1,40}',variant_id)
            or not re.fullmatch('[a-z0-9][a-z0-9-]{0,39}',run_id)
            or not all(re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',name) for name in (admin_secret,probe_config))):
        raise ValueError('SGLANG_STORED_DEPLOYMENT_INPUT_CHANGED')
    ns=overlay['namespace']
    if ns!={'0.5.23':'byul-sglang-stored-0523','0.5.22':'byul-sglang-stored-0522'}.get(overlay['version']):
        raise ValueError('SGLANG_STORED_DEPLOYMENT_ISOLATION_REQUIRED')
    spec=deepcopy(deployment['spec']['template']['spec'])
    engine,=[c for c in spec['containers'] if c['name']=='engine']
    selected=overlay['engine_container']
    if (deployment['kind']!='Deployment' or deployment['metadata']['name']!='serving-engine'
            or spec.get('automountServiceAccountToken') is not False or spec.get('hostNetwork',False) is not False
            or spec.get('runtimeClassName')!='nvidia' or engine['image']!=selected['image']
            or selected['args']!=[*engine['args'],'--enable-response-store']
            or any(a.startswith('--enable-response-store') for a in engine['args'])):
        raise ValueError('SGLANG_STORED_DEPLOYMENT_SELECTION_CHANGED')
    engine['args']=selected['args']
    spec.update(containers=[engine],restartPolicy='Never',serviceAccountName='default')
    spec.pop('serviceAccount',None)
    mounted={m['name']:m for m in engine['volumeMounts']}
    volumes=[v for v in spec['volumes'] if v['name'] in mounted]
    root=f'/srv/serving/guard-env-s/{run_id}/{variant_id}'
    if ({v['name'] for v in volumes}!=set(mounted) or mounted['model'].get('readOnly') is not True
            or {v['name'] for v in volumes if 'hostPath' in v}!=set(_HOST_DIRS)|{'model'}):
        raise ValueError('SGLANG_STORED_DEPLOYMENT_VOLUME_SCOPE_CHANGED')
    for volume in volumes:
        name=volume['name']
        if name in _HOST_DIRS:
            volume['hostPath']={'path':f'{root}/{_HOST_DIRS[name]}','type':'Directory'}
        elif name=='admin-key':
            if volume['secret']['secretName']==admin_secret:
                raise ValueError('SGLANG_STORED_DEPLOYMENT_TEST_SECRET_REQUIRED')
            volume['secret']['secretName']=admin_secret
        elif name=='probe-file':
            volume['configMap']['name']=probe_config
    spec['volumes']=volumes
    pod={'apiVersion':'v1','kind':'Pod','metadata':{'name':variant_id,'namespace':ns,'labels':{'guard.run':run_id,_LABEL:variant_id}},
         'spec':spec}
    # Do not create the Pod or claim that its named Secret or storage exists.
    return pod,{'schema':'guard-sglang-stored-variant-pod-preview/1','name':variant_id,'namespace':ns,
        'version':overlay['version'],'pod_sha256':sha256_hex(canonical_json(pod)),
        'host_dirs_to_stage':[f'{root}/{v}' for v in _HOST_DIRS.values()],
        'runtime_asset_bundle_required':True,'credential_source_bound':False,'applied':False}
