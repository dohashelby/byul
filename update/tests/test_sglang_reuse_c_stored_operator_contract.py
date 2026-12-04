"""Pinned source review and complete local JSON -> existing snapshot consumer.

All bytes are newly created CPU examples. No operator module is imported and
no Kubernetes, SSM, worker, HTTP or GPU callback is executed.
"""
import ast
import json
from pathlib import Path

import pytest

from guard.models import canonical_json, load_pack, sha256_hex
from tests.test_sglang_reuse_c_stored_snapshot import executor_for
from tests.test_sglang_reuse_c_stored_stage import trial_inputs
from tools.sglang_reuse_c_stored_operator_contract import review
from tools.sglang_reuse_c_stored_stage import stage


# Exact read function from main-owned-side-next.py da6f3b2d...; its operator
# run/deployment functions are deliberately absent from this CPU source fixture.
READ_SOURCE = '''
def read_owned_kube(prefix, args, kubeconfig):
    require(len(args) >= 2 and args[0] == "get"
            and args[1] in {"deployment", "pod", "pods", "namespace", "networkpolicy"},
            "Dedicated API read is outside its Kubernetes scope")
    result = capture_pipes([*prefix, *args], timeout=24, env_extra={"KUBECONFIG": str(kubeconfig)},
                           max_stdout_bytes=2 * 1024**2, max_stderr_bytes=4096)
    if result["returncode"] != 0 or result.get("capture", {}).get("complete") is not True:
        raise OSError("OWNED_REQ06_KUBERNETES_READ_INCOMPLETE")
    return result["stdout_bytes"]
'''

BRIDGE_SOURCE = '''
raise AssertionError("Supplied source must be parsed, never executed")
def start_fixture():
    scope = {"declaration_capture_sha256": sha256_hex(canonical_json(installed))}
def capture_trial():
    write(directory, "installed-sources-before-get.json", installed)
    inputs = {INPUT_REFS}
    return stage(inputs, output_dir=directory / "product-input")
'''
DRIVER_SOURCE = READ_SOURCE + '''
def run_owned_side():
    def local_read(*args):
        return read_owned_kube(prefix, args, kubeconfig)
    return bridge.capture_trial(kube=local_read)
'''


@pytest.mark.parametrize('preserved',[False,True])
def test_selector_profile_distinguishes_reviewed_fix_from_preserved_R42_failure(tmp_path,preserved):
    from tests.test_sglang_reuse_c_stored_podlist_clock import READ_SOURCE as fixed
    # Historical R41 declared branch as used in R42, for static CPU review only.
    broken=fixed.replace('''        generation = r"guard\\.run=sglang-store-r[0-9]{1,5}-(candidate|baseline)"
        if re.fullmatch("app=byul-owned-stored-response-trial," + generation, selector):
            args = ("get", "--raw", "/api/v1/namespaces/serving-lab/pods?" + urlencode({"labelSelector": selector}))
        else:
            require(selector == "app=serving-engine" or re.fullmatch(generation, selector),
                    "Dedicated Kubernetes list selector is outside the owned trial")''','''        require(re.fullmatch(r"app=byul-owned-stored-response-trial,guard\\.run=sglang-store-r[0-9]{1,5}-(candidate|baseline)", selector),
                "Dedicated post-GET list selector is outside the owned trial")
        args = ("get", "--raw", "/api/v1/namespaces/serving-lab/pods?" + urlencode({"labelSelector": selector}))''')
    assert fixed!=broken
    source=DRIVER_SOURCE.replace(READ_SOURCE,fixed if preserved else broken)
    refs='"installed_source_before_get": file_ref(directory / "installed-sources-before-get.json")'
    result=review({'schema':'guard-owned-stored-operator-contract-input/1','cycle_id':'R42',
        'require_selector_preservation':True,
        'bridge':save(tmp_path,'bridge.py',BRIDGE_SOURCE.replace('INPUT_REFS',refs).encode()),
        'driver':save(tmp_path,'driver.py',source.encode())})
    assert result['local_source_contract_complete'] is preserved
    assert result['ast_observations']['ordinary_startup_selector_preserved_declared'] is preserved
    assert not result['operator_modules_executed'] and not result['operational_execution_ready']


def save(tmp_path, name, raw):
    p=tmp_path/name;p.write_bytes(raw)
    return {'path':str(p),'sha256':sha256_hex(raw)}


@pytest.mark.parametrize('linked', [False, True])
def test_existing_saved_assessment_must_be_linked_into_actual_stage_input(tmp_path, linked):
    refs='"post_cleanup_source": file_ref(directory / "post-cleanup/source-binding.json")'
    if linked:
        refs+=', "installed_source_before_get": file_ref(directory / "installed-sources-before-get.json")'
    result=review({'schema':'guard-owned-stored-operator-contract-input/1','cycle_id':'R39',
        'bridge':save(tmp_path,'bridge.py',BRIDGE_SOURCE.replace('INPUT_REFS',refs).encode()),
        'driver':save(tmp_path,'driver.py',DRIVER_SOURCE.encode())})
    assert result['local_source_contract_complete'] is linked
    assert result['gaps']==([] if linked else ['saved_assessment_reference_passed_to_stage'])
    assert result['classification']=='STATIC_SOURCE_ONLY'
    assert not result['operator_modules_executed'] and not result['operational_execution_ready']
    assert not result['producer_authenticated'] and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_complete_large_local_read_bytes_reach_post_cleanup_snapshot_without_live_reads(tmp_path,monkeypatch,version):
    env,values,inputs,_=trial_inputs(tmp_path,version,source_assessment=True)
    # API bookkeeping padding only; no request body, credentials or live data.
    pods=canonical_json({'kind':'PodList','items':[],
        'metadata':{'resourceVersion':'EXAMPLE-1','example_capture_padding':'x'*54020}})
    assert len(pods)>54020
    calls=[]
    def capture(argv,**kwargs):
        calls.append((argv,kwargs))
        return {'returncode':0,'capture':{'complete':True},'stdout_bytes':pods}
    def require(value,message):
        if not value:raise ValueError(message)
    namespace={'capture_pipes':capture,'require':require}
    # Compile only the fixed read function above, not a supplied operator module.
    exec(compile(ast.parse(READ_SOURCE),'<fixed CPU read function>','exec'),namespace)
    exact=namespace['read_owned_kube'](['kubectl-example-never-executed'],
        ('get','pods','-l','guard.run=EXAMPLE','-o','json'),tmp_path/'example-kubeconfig')
    assert exact is pods and len(calls)==1
    assert calls[0][1]['max_stdout_bytes']==2*1024**2
    post=json.loads(Path(inputs['post_cleanup']['path']).read_bytes())
    post['pod_list']=save(tmp_path,'complete-pod-list.json',exact)
    inputs['post_cleanup']=save(tmp_path,'complete-post.json',canonical_json(post))
    receipt=stage(inputs,output_dir=tmp_path/'stage')
    cfg=json.loads(Path(receipt['executor_settings']['path']).read_bytes())
    executor,live_calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    cleanup=draft.observations['stored_cleanup'].value[0]['separate_post_cleanup_originals']
    assert cleanup['originals_sha256']['pod_list']==sha256_hex(pods)
    assert live_calls==[] and draft.status.value=='COMPLETED' and draft.data_origin.value=='EXAMPLE'
    assert cleanup['pod_uid_absent_in_saved_list'] and not cleanup['actual_cleanup_verified']
    assert draft.observations['stored_scope_complete'].value is False
