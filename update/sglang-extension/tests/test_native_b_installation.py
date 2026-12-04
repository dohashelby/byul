"""EXAMPLE schema/comparison only; Linux producer test is separate."""
from copy import deepcopy
import hashlib
import pytest
from guard_sglang.native_b import installation as host,installation_observation as reader
from test_native_b_initialization import CONTEXT


def config(version='0.5.23'):
    return {'schema':'guard-sglang-installation-input/1','version':version,'environment_sha256':'a'*64,
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'input_kind':'EXAMPLE',
        'expected_context':dict(CONTEXT),'expected_mount_namespace':123,
        'roots':[{'id':'packages','path':'/EXAMPLE/site-packages','metadata':True}],
        'source_files':[{'root':'packages','relative':'sglang/launch_server.py','sha256':'e'*64}],
        'approved_distributions':{'sglang':{'version':version,'files':{k:'f'*64 if k in ('METADATA','WHEEL','RECORD') else None for k in reader.METADATA_FILES}}}}


def world(version='0.5.23'):
    c=config(version);recipe=host.installation_contract(c)
    mount={'id':1,'parent_id':0,'device':'1:2','root_sha256':'0'*64,'point_sha256':'1'*64,
        'filesystem_sha256':'2'*64,'source_sha256':'3'*64,'read_only':True,'options_sha256':'4'*64}
    file={'bytes':1,'sha256':'f'*64,'identity':[1,2,0o100644,1000,1000,1,1,1,1],'group_or_other_writable':False}
    p={k:c[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind')}
    p.update(schema='guard-sglang-installation-observation/1',started_ns=1,finished_ns=2,
        actor_before=dict(CONTEXT),actor_after=dict(CONTEXT),mount_namespace=123,mountinfo_sha256='5'*64,
        roots=[{'id':'packages','identity':[1,3,0o40755,1000,1000,1,1,1,2],'mount':mount,'descendant_mounts':[],'metadata':True}],
        distributions=[{'root':'packages','directory_sha256':'6'*64,'name':'sglang','version':version,
            'files':{k:deepcopy(file) if k in ('METADATA','WHEEL','RECORD') else None for k in reader.METADATA_FILES},
            'dependencies':[],'entry_points':[],'mount':deepcopy(mount)}],
        source_files=[{'root':'packages','relative_sha256':reader.sha(b'sglang/launch_server.py'),
            **deepcopy(file),'sha256':'e'*64,'mount':deepcopy(mount),'approved_digest_matches':True}],
        pth_files=[],gaps=[],omitted_distribution_details=0,inventory_complete=True,metadata_approval_match=True,
        actual_loaded_modules_verified=False,all_installed_content_verified=False,image_approval_verified=False,
        producer_authenticated=False,whole_scope_complete=False)
    e={'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
        'process_source_before_sha256':reader.PROCESS_SHA256,'process_source_after_sha256':reader.PROCESS_SHA256,
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'packet':p,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return c,recipe,p,e


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_recipe_and_normalized_comparison_keep_original_EXAMPLE_and_effect_qualification(version):
    c,recipe,p,e=world(version);value=recipe['project'](e,launch_argv_sha256='7'*64)
    assert value['collection_usable'] and value['comparison']['kind']=='observed' and value['metadata_approval_match']
    assert value['data_scope']=='EXAMPLE' and not value['producer_authenticated'] and not value['whole_scope_complete']
    assert not value['actual_loaded_modules_verified'] and not value['all_installed_content_verified']
    before=value['comparison_sha256'];p['roots'][0]['identity'][1]+=1;p['roots'][0]['mount']['id']+=20
    assert recipe['project'](e,launch_argv_sha256='7'*64)['comparison_sha256']==before
    assert reader.sha(recipe['source'])==host.SOURCE_SHA256 and reader.sha(recipe['dependency_asset']['source'])==reader.PROCESS_SHA256


@pytest.mark.parametrize('damage',['source','helper','stdin','private','mount','effect','type','outcome','duplicate-source','context','missing-source'])
def test_malformed_wire_or_false_qualification_is_rejected(damage):
    c,recipe,p,e=world()
    if damage=='source':e['source_after_sha256']='0'*64
    elif damage=='helper':e['process_source_after_sha256']='0'*64
    elif damage=='stdin':e['stdin_sha256']='0'*64
    elif damage=='private':p['distributions'][0]['private']='EXAMPLE-secret'
    elif damage=='mount':p['roots'][0]['mount']['read_only']=[]
    elif damage=='effect':p['all_installed_content_verified']=True
    elif damage=='type':p['distributions'][0]['root']=[]
    elif damage=='outcome':p['metadata_approval_match']=False
    elif damage=='duplicate-source':p['source_files'].append(deepcopy(p['source_files'][0]))
    elif damage=='missing-source':p['source_files']=[]
    else:p['actor_after']={}
    with pytest.raises(ValueError):recipe['project'](e,launch_argv_sha256='7'*64)


@pytest.mark.parametrize('damage',['binding','cleanup','transport','missing','ambiguous'])
def test_partial_metadata_keeps_raw_facts_without_comparison_qualification(damage):
    c,recipe,p,e=world()
    if damage=='binding':e['binding_after_sha256']='0'*64
    elif damage=='cleanup':e['transport_report']['cleanup_errors']=['EXAMPLE-unretained-secret']
    elif damage=='transport':e['transport_report']['capture_complete']=False
    elif damage=='missing':p.update(gaps=['REQUIRED_DISTRIBUTION_FILE_MISSING'],inventory_complete=False,metadata_approval_match=False)
    else:
        p['distributions'].append(deepcopy(p['distributions'][0]));p.update(gaps=['DISTRIBUTION_IDENTITY_AMBIGUOUS'],inventory_complete=False,metadata_approval_match=False)
    result=recipe['project'](e,launch_argv_sha256='7'*64)
    assert result['packet']['distributions'] and not result['collection_usable'] and result['comparison'] is None
    assert 'EXAMPLE-unretained-secret' not in repr(result)


@pytest.mark.parametrize('damage',['relative','duplicate','approval-none','version','root','context'])
def test_missing_inputs_and_path_escape_are_not_defaults(damage):
    c=config()
    if damage=='relative':c['source_files'][0]['relative']='../EXAMPLE-private'
    elif damage=='duplicate':c['roots']*=2
    elif damage=='approval-none':c['approved_distributions']=None
    elif damage=='version':c['version']=[]
    elif damage=='root':c['roots'][0]['path']='/EXAMPLE/../private'
    else:c['expected_context']={}
    with pytest.raises(ValueError):host.installation_contract(c)


def test_readonly_mount_parser_distinguishes_overlay_and_ambiguous_mount_points():
    raw=b'1 0 8:1 / / ro - overlay overlay rw\n2 1 8:2 /source /opt/sglang rw - ext4 /dev/EXAMPLE rw\n'
    rows=reader.mount_table(raw);assert reader.mount_for('/opt/sglang/lib/x',rows)['id']==2
    assert 'EXAMPLE' not in repr(reader.mount_for('/opt/sglang/lib/x',rows))
    with pytest.raises(ValueError):reader.mount_for('/opt/sglang/x',rows+[dict(rows[-1],id=3)])


def test_changed_package_or_entrypoint_changes_comparison_without_inventing_runtime_violation():
    c,recipe,p,e=world();a=recipe['project'](e,launch_argv_sha256='7'*64)
    p['distributions'][0]['version']='9.9.9';p['metadata_approval_match']=False
    b=recipe['project'](e,launch_argv_sha256='8'*64)
    assert a['comparison']['package_entries']!=b['comparison']['package_entries']
    assert a['comparison']['launch_argv_sha256']!=b['comparison']['launch_argv_sha256']
    assert not b['metadata_approval_match'] and not b['image_approval_verified']


def test_equal_metadata_on_same_mount_with_a_different_selected_root_is_a_distinct_approval_input():
    c,recipe,p,e=world();before=recipe['project'](e,launch_argv_sha256='7'*64)
    c['roots'][0]['path']='/EXAMPLE/other-site-packages'
    e['stdin_sha256']=reader.sha(host.canonical(c))
    after=host.project_installation(e,config=c,launch_argv_sha256='7'*64)
    assert before['comparison']['package_entries']==after['comparison']['package_entries']
    assert before['comparison']['mount_entries']!=after['comparison']['mount_entries']
    assert before['comparison_sha256']!=after['comparison_sha256']
