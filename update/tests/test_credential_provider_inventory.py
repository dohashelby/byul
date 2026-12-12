"""Provider references stay separate from real use, values and whole coverage."""
from copy import deepcopy
import json
import re
from types import SimpleNamespace as NS
import pytest
from guard.adapters import credential_provider_inventory as inv
from guard.executors import credential_provider_inventory as consume
from guard.executors.kubernetes_credential_exposure import KubernetesCredentialExposureExecutor
from guard.models import canonical_json,sha256_hex
from tests.test_lifecycle_capture import external  # noqa: F401
from tests.test_worker_security import assets,sample

PRIVATE='EXAMPLE_SECRET_VALUE_MUST_NEVER_BE_READ'


def inputs():
    binding={'pod_uid':'EXAMPLE-uid','pod':'EXAMPLE-pod','namespace':'EXAMPLE-ns','container':'engine'}
    pod={'kind':'Pod','metadata':{'uid':binding['pod_uid'],'name':binding['pod'],'namespace':binding['namespace'],
        'annotations':{'sensitive':PRIVATE}},'spec':{'containers':[{'name':'engine',
            'env':[{'name':'DIRECT','value':PRIVATE},{'name':'REF','valueFrom':{'secretKeyRef':{'name':'example-secret','key':'api-key'}}}],
            'envFrom':[{'prefix':'APP_','configMapRef':{'name':'example-config'}}],
            'volumeMounts':[{'name':'projected','mountPath':'/var/run/identity','readOnly':True},
                {'name':'csi','mountPath':'/var/run/external'}]}],
        'volumes':[{'name':'projected','projected':{'sources':[{'serviceAccountToken':{'audience':PRIVATE,'path':'token'}},
            {'secret':{'name':'example-secret','items':[{'key':PRIVATE,'path':'key'}]}}]}},
            {'name':'csi','csi':{'driver':'example.test','volumeAttributes':{'secret':PRIVATE}}}]}}
    return pod,binding


def provider_inputs():
    binding={'pod_uid':'EXAMPLE-uid','pod':'EXAMPLE-pod','namespace':'EXAMPLE-ns','container':'engine'}
    pod={'kind':'Pod','metadata':{'uid':binding['pod_uid'],'name':binding['pod'],'namespace':binding['namespace']},
        'spec':{'containers':[{'name':'engine',
            'env':[{'name':'REF','valueFrom':{'secretKeyRef':{'name':'env-secret','key':'api-key'}}},
                {'name':'DIRECT','value':PRIVATE}],
            'envFrom':[{'prefix':'APP_','secretRef':{'name':'envfrom-secret'}}],
            'volumeMounts':[{'name':'projected','mountPath':'/var/run/identity','readOnly':True},
                {'name':'aws','mountPath':'/etc/aws','readOnly':True},
                {'name':'csi','mountPath':'/var/run/external'},
                {'name':'opaque','mountPath':'/var/run/opaque'}]}],
        'volumes':[{'name':'projected','projected':{'sources':[
                {'serviceAccountToken':{'audience':PRIVATE,'path':'token'}},
                {'secret':{'name':'projected-secret','items':[{'key':'app-secret-key','path':'app-key'}]}}]}},
            {'name':'aws','secret':{'secretName':'aws-secret','items':[{'key':'aws-key-name','path':'credentials'}]}},
            {'name':'csi','csi':{'driver':'example.test','volumeAttributes':{'secret':PRIVATE}}},
            {'name':'opaque','secret':{'secretName':'opaque-secret'}}]}}
    return pod,binding


def provider_record(results=None,mounts=None):
    return {'schema':'guard-owned-worker-security/1','profile':'vllm-owned-worker-security/1','session':'a'*32,
        'rank':0,'context':{'pid':42,'start_ticks':99,'uid_effective':1000,'gid_effective':1000,'cap_eff':'0',
            'pid_namespace_inode':12,'mount_namespace_inode':13,'time_namespace_inode':14,
            'time_offsets_sha256':'d'*64,'boot_sha256':'b'*64,'mountinfo_sha256':'e'*64},
        'environment_names':['REF','APP_TOKEN'],
        'credential_results':results or {'/var/run/identity/token':'denied',
            '/var/run/identity/app-key':'candidate_readable','/etc/aws/credentials':'absent',
            '/var/run/external/secret':'unknown','/var/run/opaque/key':'unknown','/not/declared':'absent'},
        'mounts':mounts if mounts is not None else [
            {'path':'/var/run/identity','read_only':True,'noexec':False,'filesystem':'tmpfs'},
            {'path':'/etc/aws','read_only':True,'noexec':False,'filesystem':'tmpfs'},
            {'path':'/var/run/external','read_only':False,'noexec':False,'filesystem':'fuse'},
            {'path':'/var/run/opaque','read_only':True,'noexec':False,'filesystem':'tmpfs'},
            {'path':'/models','read_only':True,'noexec':True,'filesystem':'ext4'}]}


def test_declared_provider_ancestry_and_worker_outcomes_are_bound_without_values_or_contents():
    pod,binding=provider_inputs();declarations=inv.project(pod,binding)
    value=inv.bind(declarations,[provider_record()],roster_complete=True,same_pod_generation=True)
    text=json.dumps(value)
    by_path={row['path']:row for row in value['candidates']}
    token=by_path['/var/run/identity/token'];assert token['ancestry_state']=='exact'
    assert token['declared_ancestry']==[{'mount_path':'/var/run/identity','kind':'projected',
        'volume_name_sha256':declarations['mounted_sources'][0]['volume_name_sha256'],
        'read_only_declared':True,'source_kind':'serviceAccountToken','source_path':'token'}]
    app=by_path['/var/run/identity/app-key'];assert app['ancestry_state']=='exact'
    assert app['declared_ancestry'][0]['item_path']=='app-key'
    assert app['declared_ancestry'][0]['key_sha256']==inv._ref('app-secret-key')
    aws=by_path['/etc/aws/credentials'];assert aws['ancestry_state']=='exact'
    assert aws['declared_ancestry'][0]['key_sha256']==inv._ref('aws-key-name')
    assert by_path['/var/run/external/secret']['ancestry_state']=='driver_defined_only'
    assert by_path['/var/run/opaque/key']['ancestry_state']=='object_file_name_unresolved'
    assert by_path['/not/declared']['ancestry_state']=='no_declared_mount'
    worker=token['workers'][0]
    assert worker['outcome']=='denied' and worker['mount_observed'] is True
    assert worker['actual_read_only'] is True and worker['actual_noexec'] is False
    assert re.fullmatch('[0-9a-f]{64}',worker['record_sha256'])
    assert value['candidate_outcomes_bound'] is True
    assert value['declaration_ancestry_bound'] is False and value['declared_ancestry_complete'] is False
    assert value['cross_pid_environment_values_used'] is False
    assert all(value[key] is False for key in ('environment_value_delivery_verified',
        'provider_resolution_verified','credential_use_verified','provider_authority_verified','whole_inheritance_verified'))
    assert value['environment'][0]=={'name':'REF','source':'secretKeyRef',
        'reference':declarations['environment'][0]['reference'],'observed_in_workers':[0],
        'value_delivery_verified':False}
    assert value['environment_sources'][0]['name_resolution']=='provider_object_keys_required'
    for private in(PRIVATE,'api-key','app-secret-key','aws-key-name','aws-secret','projected-secret','opaque-secret'):
        assert private not in text


def test_exact_declared_ancestry_requires_current_pod_roster_and_observed_worker_mounts():
    pod,binding=provider_inputs();declarations=inv.project(pod,binding)
    results={'/var/run/identity/token':'denied','/var/run/identity/app-key':'candidate_readable',
        '/etc/aws/credentials':'absent','/var/run/external/secret':'unknown'}
    mounts=[{'path':'/var/run/identity','read_only':True,'noexec':False,'filesystem':'tmpfs'},
        {'path':'/etc/aws','read_only':True,'noexec':False,'filesystem':'tmpfs'}]
    record=provider_record(results=results,mounts=mounts)
    exact=inv.bind(declarations,[record],roster_complete=True,same_pod_generation=True)
    assert exact['declared_ancestry_complete'] is False  # CSI remains driver-defined.
    assert exact['declaration_ancestry_bound'] is False
    exact_results={'/var/run/identity/token':'denied','/var/run/identity/app-key':'candidate_readable',
        '/etc/aws/credentials':'absent'}
    exact=inv.bind(declarations,[provider_record(results=exact_results,mounts=mounts)],
        roster_complete=True,same_pod_generation=True)
    assert exact['declared_ancestry_complete'] is True and exact['worker_mounts_observed'] is True
    assert exact['candidate_outcomes_bound'] is True and exact['declaration_ancestry_bound'] is True
    assert exact['diagnostic_codes']==['PROVIDER_ENVIRONMENT_SOURCE_KEYS_UNRESOLVED']
    assert inv.bind(declarations,[provider_record(results=exact_results,mounts=mounts)],
        roster_complete=True,same_pod_generation=False)['declaration_ancestry_bound'] is False
    assert inv.bind(declarations,[provider_record(results=exact_results,mounts=mounts)],
        roster_complete=False,same_pod_generation=True)['declaration_ancestry_bound'] is False
    missing=inv.bind(declarations,[provider_record(results=exact_results,mounts=mounts[1:])],
        roster_complete=True,same_pod_generation=True)
    assert missing['worker_mounts_observed'] is False and missing['declaration_ancestry_bound'] is False
    assert 'PROVIDER_WORKER_MOUNT_NOT_OBSERVED' in missing['diagnostic_codes']
    mismatch=inv.bind(declarations,[provider_record(results=exact_results,mounts=[
        {**mounts[0],'read_only':False},mounts[1]])],roster_complete=True,same_pod_generation=True)
    assert 'PROVIDER_MOUNT_READ_ONLY_DECLARATION_MISMATCH' in mismatch['diagnostic_codes']


def test_binding_never_reads_cross_pid_environment_values_or_unlisted_record_fields():
    class PrivateValue:
        def __str__(self):raise AssertionError('cross-PID environment value inspected')
        def __repr__(self):raise AssertionError('cross-PID environment value inspected')
    pod,binding=provider_inputs();declarations=inv.project(pod,binding)
    record=provider_record();record['environment_values']={'CROSS_PID_VALUE':PrivateValue()}
    record['context']['environment_values']={'CROSS_PID_VALUE':PrivateValue()}
    value=inv.bind(declarations,[record],roster_complete=True,same_pod_generation=True)
    text=json.dumps(value)
    assert value['cross_pid_environment_values_used'] is False
    assert value['environment'][0]['observed_in_workers']==[0]
    assert 'CROSS_PID_VALUE' not in text and PRIVATE not in text


def test_malformed_worker_outcome_or_mount_cannot_form_a_binding():
    pod,binding=provider_inputs();declarations=inv.project(pod,binding)
    bad=provider_record();bad['credential_results']['/var/run/identity/token']='PASS'
    with pytest.raises(ValueError,match='WORKER_BINDING_UNVERIFIED'):
        inv.bind(declarations,[bad],roster_complete=True,same_pod_generation=True)
    bad=provider_record();bad['mounts'][0]['read_only']='true'
    with pytest.raises(ValueError,match='WORKER_BINDING_UNVERIFIED'):
        inv.bind(declarations,[bad],roster_complete=True,same_pod_generation=True)
    first=provider_record();second=provider_record();second['rank']=1
    second['credential_results'].pop('/not/declared')
    with pytest.raises(ValueError,match='WORKER_BINDING_UNVERIFIED'):
        inv.bind(declarations,[first,second],roster_complete=True,same_pod_generation=True)


def test_closed_projection_keeps_reference_kinds_without_values_or_contents():
    pod,binding=inputs();value=inv.project(pod,binding);text=json.dumps(value)
    assert value['declarations_complete']and PRIVATE not in text
    assert 'example-secret'not in text and 'api-key'not in text
    assert [r['source']for r in value['environment']]==['literal-declaration','secretKeyRef']
    assert value['mounted_sources'][0]['sources'][0]=={'kind':'serviceAccountToken','path':'token'}
    assert all(value[k]is False for k in('provider_resolution_verified','credential_use_verified','provider_authority_verified','whole_inheritance_verified'))


def test_literal_value_is_not_even_inspected_or_hashed():
    pod,binding=inputs()
    class PrivateValue:
        def __str__(self):raise AssertionError('literal inspected')
        def __repr__(self):raise AssertionError('literal inspected')
    pod['spec']['containers'][0]['env'][0]['value']=PrivateValue()
    assert inv.project(pod,binding)['environment'][0]=={'name':'DIRECT','source':'literal-declaration'}


def test_audience_and_csi_attributes_are_not_even_inspected():
    pod,binding=inputs()
    class PrivateValue:
        def __str__(self):raise AssertionError('non-ancestry provider field inspected')
        def __repr__(self):raise AssertionError('non-ancestry provider field inspected')
    pod['spec']['volumes'][0]['projected']['sources'][0]['serviceAccountToken']['audience']=PrivateValue()
    pod['spec']['volumes'][1]['csi']['volumeAttributes']={'secret':PrivateValue()}
    value=inv.project(pod,binding)
    assert value['declarations_complete']
    assert value['mounted_sources'][0]['sources'][0]=={'kind':'serviceAccountToken','path':'token'}


@pytest.mark.parametrize('damage',['uid','namespace','container','duplicate-container','deleted','oversized','duplicate-volume'])
def test_unbound_or_ambiguous_api_data_is_rejected(damage):
    pod,binding=inputs()
    if damage in{'uid','namespace'}:pod['metadata'][damage]='other'
    elif damage=='container':binding['container']='other'
    elif damage=='duplicate-container':pod['spec']['containers']*=2
    elif damage=='deleted':pod['metadata']['deletionTimestamp']='EXAMPLE'
    elif damage=='oversized':pod['spec']['containers'][0]['env']=[{}]*1025
    else:pod['spec']['volumes']*=2
    with pytest.raises(ValueError,match='DECLARATIONS_UNVERIFIED'):inv.project(pod,binding)


def test_partial_later_declaration_keeps_earlier_name_without_absence_claim():
    pod,binding=inputs();pod['spec']['containers'][0]['env'].append({'name':'DIRECT','value':PRIVATE})
    value=inv.project(pod,binding)
    assert value['environment'][0]['name']=='DIRECT'and not value['declarations_complete']
    assert value['diagnostic_codes']==['PROVIDER_ENV_DECLARATION_UNVERIFIED']


def test_name_presence_is_not_value_equivalence_origin_or_provider_use():
    pod,binding=inputs();value=inv.associate(inv.project(pod,binding),[
        {'rank':1,'environment_names':['DIRECT','OTHER']},{'rank':0,'environment_names':['REF']}],roster_complete=False)
    assert [r['rank']for r in value['workers']]==[0,1]
    assert value['workers'][0]['declared_names_observed']==['REF']
    assert value['workers'][1]['declared_names_not_observed']==['REF']
    assert all(value[k]is False for k in('selected_tp_roster_verified','absence_proves_provider_nonuse',
        'value_equivalence_verified','parent_inheritance_verified','provider_use_verified'))


@pytest.mark.parametrize('damage',['duplicate-rank','bad-name','bool-rank','oversized'])
def test_malformed_worker_associations_do_not_establish_a_roster(damage):
    pod,binding=inputs();rows=[{'rank':0,'environment_names':['DIRECT']}]
    if damage=='duplicate-rank':rows*=2
    elif damage=='bad-name':rows[0]['environment_names']=['NAME='+PRIVATE]
    elif damage=='bool-rank':rows[0]['rank']=True
    else:rows[0]['environment_names']=['NAME']*1025
    with pytest.raises(ValueError):inv.associate(inv.project(pod,binding),rows,roster_complete=True)


@pytest.mark.parametrize('damage',[None,'changed','late-failure','unregistered','wrong-target','wrong-pid',
    'partial-roster','wrong-pod-generation','policy-paths'])
def test_worker_link_requires_exact_existing_registered_source_and_current_process(external,damage):
    prepared,cfg=assets(external);record=sample(prepared,cfg);target={'schema':'EXAMPLE'}
    pod,binding=inputs();pod['spec']['containers'][0]['env'].append({'name':'EXAMPLE_MARKER_NAME','value':PRIVATE})
    before={'available':True,'declarations':inv.project(pod,binding),'diagnostic_codes':[]};after=deepcopy(before)
    worker={'available':True,'qualified_registered':True,'target_sha256':sha256_hex(canonical_json(target)),
        'prepared_sha256':sha256_hex(canonical_json(prepared)),'records':[record]}
    summary={'worker_security_probe':worker,'worker_security_scope':{'selected_tp_worker_roster_verified':True},
        'fixture':{'candidate_paths':cfg['credential_paths']},
        'process_observation':{'binding_verified_before_after':True,
            'binding_before':{'pod_uid':binding['pod_uid']},'binding_after':{'pod_uid':binding['pod_uid']},
            'packet':{'capture_subject':{'pid_namespace_inode':12},'processes':[{'pid':42,'start_ticks':99,
                'uid_effective':1000,'cap_eff':'0','mount_namespace_inode':13,'pid_identity_stable':True,
                'environment_names':['CROSS_PID_ONLY'],'environment_values':{'TOKEN':PRIVATE}}]}}}
    if damage=='changed':after['declarations']['environment'].pop()
    elif damage=='late-failure':after={'available':False,'declarations':None,'diagnostic_codes':['EXAMPLE_LATE_READ_FAILURE']}
    elif damage=='unregistered':worker['qualified_registered']=False
    elif damage=='wrong-target':worker['target_sha256']='0'*64
    elif damage=='wrong-pid':summary['process_observation']['packet']['processes'][0]['start_ticks']+=1
    elif damage=='partial-roster':summary['worker_security_scope']['selected_tp_worker_roster_verified']=False
    elif damage=='wrong-pod-generation':summary['process_observation']['binding_after']['pod_uid']='other'
    elif damage=='policy-paths':summary['fixture']['candidate_paths']=['/other']
    ctx=NS(_worker_security_prepared=external/'worker/manifest.json',target=target)
    value=consume.finish(ctx,before,after,summary)
    assert not value['gpu_qualified']and not value['qualified_registered']and not value['provider_scope_verified']
    assert all(value[key]is False for key in('provider_resolution_verified','credential_use_verified',
        'provider_authority_verified','whole_inheritance_verified','declaration_ancestry_bound'))
    assert value['candidate_access_refusal_bound']is (damage in{None,'wrong-pod-generation'})
    link=value['worker_associations']
    if damage in{'unregistered','wrong-target'}:assert link is None and value['provider_bindings'] is None
    elif damage=='wrong-pid':
        assert link['workers']==[]and not link['selected_tp_roster_verified']
        assert value['provider_bindings']['candidates']==[]
    else:
        assert link['workers'][0]['declared_names_observed']==['EXAMPLE_MARKER_NAME']
        assert link['selected_tp_roster_verified']is (damage in{None,'wrong-pod-generation','policy-paths'})
        assert value['provider_bindings'] is not None
        assert value['provider_bindings']['candidate_outcomes_bound']is (damage in{None,'wrong-pod-generation','policy-paths'})
        assert value['candidate_paths_match_policy']is (damage!='policy-paths')
        if damage=='wrong-pod-generation':assert 'PROVIDER_POD_GENERATION_UNVERIFIED' in value['diagnostic_codes']
        if damage=='policy-paths':assert 'CREDENTIAL_PROVIDER_PROBE_PATHS_DIFFER_FROM_POLICY' in value['diagnostic_codes']
    assert PRIVATE not in json.dumps(value) and 'CROSS_PID_ONLY' not in json.dumps(value)


@pytest.mark.parametrize('bad',[None,'true',1,{},[]])
def test_opt_in_requires_a_boolean_before_any_transport_or_process_read(bad):
    with pytest.raises(ValueError,match='CREDENTIAL_PROVIDER_CONFIGURATION_INVALID'):
        KubernetesCredentialExposureExecutor({'provider_inventory':bad})


def test_provider_inventory_crosses_existing_evd_judge_report_and_export(tmp_path,monkeypatch):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.runtime import kubernetes_http
    from guard.store import Store
    from tests.builders import baseline_pack,policy,T0
    from tests.test_kubernetes_process_consumers import ProcessWorld,CREDENTIAL_VALUES
    from tests.test_model_preparation_integration import full_inputs
    env,target=full_inputs();target['lab']=False;world=ProcessWorld(target)
    monkeypatch.setattr(kubernetes_http,'capture_pipes',world.runner)
    pack=baseline_pack();pol=policy(pack.ref(),scope={'include':['PLT-04']},values={'PLT-04':CREDENTIAL_VALUES})
    for name,obj in [('environment',env.to_dict()),('policy',pol.to_dict()),('target',target)]:
        (tmp_path/(name+'.json')).write_bytes(canonical_json(obj))
    cfg=tmp_path/'guard.toml';cfg.write_text('[executors]\ncredential_exposure="kubernetes"\n[adapter]\nname="vllm"\n[credential_exposure]\nprovider_inventory=true\ntarget='+json.dumps(str(tmp_path/'target.json'))+'\n')
    runner=CliRunner();common=['--config',str(cfg),'--store',str(tmp_path/'store')]
    def cli(args):
        result=runner.invoke(app,list(map(str,args)))
        if result.exit_code!=0:pytest.fail(result.output,pytrace=False)
    cli(['select','--pack',pack.path,'--env',tmp_path/'environment.json','--policy',tmp_path/'policy.json',*common])
    plan,=Store.read_only(tmp_path/'store').iter_kind('PLAN')
    cli(['run','--plan',plan.id,'--pack',pack.path,*common]);cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),*common])
    cli(['report','--plan',plan.id,'--as-of',T0.isoformat(),'--json',tmp_path/'report.json',*common]);cli(['verify',*common])
    store=Store.read_only(tmp_path/'store');evd,=store.iter_kind('EVD');res,=store.iter_kind('RES')
    assert res.verdicts.security.value == 'FAIL' and evd.data_origin.value == 'EXAMPLE'
    assert 'CONFIRMED_VIOLATION' not in res.security_failure_tags
    artifact,=[a for a in evd.artifacts if a.name=='probe_log.jsonl']
    body=(tmp_path/'store'/artifact.path).read_text();summary=json.loads(body.splitlines()[-1])
    value=summary['credential_provider_inventory']
    assert value['before']['available']and value['declarations_stable']
    assert value['before']['declarations']['environment'][0]['name']=='TOKEN'
    assert value['provider_bindings'] is None and value['candidate_paths_match_policy'] is False
    assert not value['provider_scope_verified']and not value['declaration_ancestry_bound']and world.process_reads==1
    from tests.test_kubernetes_process_consumers import PRIVATE as PROCESS_PRIVATE
    assert PROCESS_PRIVATE not in body
    cli(['evidence','export','--store',tmp_path/'store','--output',tmp_path/'bundle.zip'])
    cli(['evidence','restore','--bundle',tmp_path/'bundle.zip','--destination',tmp_path/'restored'])
    restored=Store.read_only(tmp_path/'restored')
    for kind in('ENV','POL','PLAN','EVD','RES','RPT'):
        for obj in store.iter_kind(kind):assert restored.resolve(obj.ref()).to_dict()==obj.to_dict()
