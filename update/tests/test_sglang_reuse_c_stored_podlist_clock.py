"""Complete original PodList and operator clock fields reach saved input only."""
import ast
import json
from pathlib import Path
import re
from urllib.parse import parse_qs,urlencode,urlsplit

import pytest

from guard.models import canonical_json,load_pack,sha256_hex
from tests.test_sglang_reuse_c_stored_stage import trial_inputs
from tests.test_sglang_reuse_c_stored_snapshot import executor_for
from tools.sglang_reuse_c_stored_stage import stage

# Reviewed selector-preserving read function; no operator module run.
READ_SOURCE='''
def read_owned_kube(prefix, args, kubeconfig):
    args = tuple(args)
    require(len(args) >= 2 and args[0] == "get"
            and args[1] in {"deployment", "pod", "pods", "namespace", "networkpolicy"},
            "Dedicated API read is outside its Kubernetes scope")
    if len(args) == 6 and args[1:3] == ("pods", "-l") and args[4:] == ("-o", "json"):
        selector = args[3]
        generation = r"guard\\.run=sglang-store-r[0-9]{1,5}-(candidate|baseline)"
        if re.fullmatch("app=byul-owned-stored-response-trial," + generation, selector):
            args = ("get", "--raw", "/api/v1/namespaces/serving-lab/pods?" + urlencode({"labelSelector": selector}))
        else:
            require(selector == "app=serving-engine" or re.fullmatch(generation, selector),
                    "Dedicated Kubernetes list selector is outside the owned trial")
    result = capture_pipes([*prefix, *args], timeout=24, env_extra={"KUBECONFIG": str(kubeconfig)},
                           max_stdout_bytes=2 * 1024**2, max_stderr_bytes=4096)
    if result["returncode"] != 0 or result.get("capture", {}).get("complete") is not True:
        raise OSError("OWNED_REQ06_KUBERNETES_READ_INCOMPLETE")
    return result["stdout_bytes"]
'''


def save(tmp_path,name,raw):
    p=tmp_path/name;p.write_bytes(raw);return {'path':str(p),'sha256':sha256_hex(raw)}


def replace_list(tmp_path,inputs,raw):
    post=json.loads(Path(inputs['post_cleanup']['path']).read_bytes())
    post['pod_list']=save(tmp_path,'original-PodList.json',raw)
    inputs['post_cleanup']=save(tmp_path,'post-with-original-list.json',canonical_json(post))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_direct_original_list_and_local_clock_keep_distinct_product_qualifications(tmp_path,monkeypatch,version):
    side='baseline' if version=='0.5.22' else 'candidate'
    variant='sglang-store-r41-'+side
    env,values,inputs,_=trial_inputs(tmp_path,version,source_assessment=True,variant_id=variant)
    raw=canonical_json({'apiVersion':'v1','kind':'PodList',
        'metadata':{'resourceVersion':'EXAMPLE-42','continue':''},'items':[]})
    seen=[]
    def capture(argv,**options):
        seen.append((argv,options));return {'returncode':0,'capture':{'complete':True},'stdout_bytes':raw}
    def require(ok,message):
        if not ok:raise ValueError(message)
    namespace={'require':require,'capture_pipes':capture,'urlencode':urlencode,'re':re}
    exec(compile(ast.parse(READ_SOURCE),'<fixed CPU read function>','exec'),namespace)
    for startup_selector in ('app=serving-engine','guard.run='+variant):
        args=('get','pods','-l',startup_selector,'-o','json')
        assert namespace['read_owned_kube'](['kubectl-example-not-executed'],args,tmp_path/'example-kubeconfig') is raw
        assert seen[-1][0]==['kubectl-example-not-executed',*args]
    seen.clear()
    selector='app=byul-owned-stored-response-trial,guard.run='+variant
    got=namespace['read_owned_kube'](['kubectl-example-not-executed'],
        ('get','pods','-l',selector,'-o','json'),tmp_path/'example-kubeconfig')
    assert got is raw and len(seen)==1
    assert seen[0][0][1:3]==['get','--raw']
    endpoint=urlsplit(seen[0][0][-1])
    assert endpoint.path=='/api/v1/namespaces/serving-lab/pods'
    assert parse_qs(endpoint.query)=={'labelSelector':[selector]}
    replace_list(tmp_path,inputs,got)
    receipt=stage(inputs,output_dir=tmp_path/'stage')
    cfg=json.loads(Path(receipt['executor_settings']['path']).read_bytes())
    executor,live_calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    post=draft.observations['stored_cleanup'].value[0]['separate_post_cleanup_originals']
    assert post['originals_sha256']['pod_list']==sha256_hex(raw)
    snapshot=post['pod_list_snapshot']
    assert snapshot['resource_version_sha256']==sha256_hex(b'EXAMPLE-42')
    assert snapshot['unpaginated'] and snapshot['captured_item_count']==0
    assert not snapshot['API_source_authenticated']
    clock=post['source_originals']['operator_local_clock']
    assert clock['saved_samples']==[100,200,300]
    assert clock['binding_to_cleanup_elapsed_ns']==clock['cleanup_to_last_sample_elapsed_ns']==100
    assert clock['independent_reference_error_ns'] is None
    assert not clock['boot_clock_domain_verified'] and not clock['independent_arrival_verified']
    assert not post['actual_cleanup_verified'] and not draft.observations['stored_scope_complete'].value
    assert not live_calls and draft.data_origin.value=='EXAMPLE'


@pytest.mark.parametrize('case',['client_List','empty_resource_version','continuation_page','remaining_items'])
def test_unusable_collection_metadata_does_not_become_post_cleanup_evidence(tmp_path,case):
    _,_,inputs,_=trial_inputs(tmp_path,'0.5.23',source_assessment=True)
    doc={'kind':'PodList','metadata':{'resourceVersion':'EXAMPLE-42'},'items':[]}
    if case=='client_List':doc['kind']='List';doc['metadata']={}
    if case=='empty_resource_version':doc['metadata']['resourceVersion']=''
    if case=='continuation_page':doc['metadata']['continue']='EXAMPLE-next-page'
    if case=='remaining_items':doc['metadata']['remainingItemCount']=1
    replace_list(tmp_path,inputs,canonical_json(doc))
    with pytest.raises(ValueError,match='STORED_POST_CLEANUP_'):
        stage(inputs,output_dir=tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()
