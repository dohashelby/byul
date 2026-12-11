"""Unmodified real collector/transport/judge with owned EXAMPLE stdout only."""
from copy import deepcopy
import json
import pytest
from guard.adapters.openai_engine import SGLangAdapter
from guard.models import canonical_json, sha256_hex
from test_native_c_response_execution import produce, example
from guard_sglang.native_c.response_wire import ObservedResponseContentExecutor, ResponseReceiptRunner, ARTIFACT
from guard_sglang.native_c.response_wire_report import review_response_wire_report
HTTP_PROBE = 'EXAMPLE-only-probe-sentinel'


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_existing_gateway_route_program_preserves_normal_wire_receipt_without_observer(tmp_path, version):
    from guard_sglang.native_c.response_execution import PROFILE
    from test_native_c_response_gateway_probe import selection

    selected, world = selection(tmp_path, version)
    documents = {
        "policy": canonical_json(selected["policy"].to_dict()),
        "plan": canonical_json(selected["plan"].to_dict()),
        "target": canonical_json(selected["target"]),
        "route": canonical_json(selected["route_target"]),
        "protocol": selected["protocol_raw"],
    }
    paths = {name: tmp_path / (name + ".input") for name in documents}
    for name, body in documents.items():
        paths[name].write_bytes(body)
    config = {
        "profile": PROFILE, "policy": str(paths["policy"]), "policy_sha256": sha256_hex(documents["policy"]),
        "selected_plan": str(paths["plan"]), "selected_plan_raw_sha256": sha256_hex(documents["plan"]),
        "target_raw_sha256": sha256_hex(documents["target"]), "target_sha256": sha256_hex(documents["target"]),
        "route_target_raw_sha256": sha256_hex(documents["route"]),
        "protocol_source": str(paths["protocol"]), "protocol_source_sha256": sha256_hex(documents["protocol"]),
        "attempt_id": selected["attempt_id"],
        "upstream": {"target": str(paths["target"]), "route_target": str(paths["route"]),
                     "endpoint": selected["endpoint"], "request_timeout": 1, "allowed_key_env": "EXAMPLE_KEY"},
    }
    executor = ObservedResponseContentExecutor(config, runner=world.runner, environ={"EXAMPLE_KEY":"fixture-only-key"})
    draft = executor.run(selected["check"], selected["env"], selected["policy"].values["REQ-13"],
                         SGLangAdapter(), tmp_path / "work")
    original = next(item for item in draft.artifacts if item.name == ARTIFACT)
    result = json.loads(original.path.read_bytes())
    originals = [(row["target"], row["case"], row["outcome"]) for row in result["rows"]]
    assert ("gateway", "normal", 200) in originals and ("engine", "normal", 200) in originals
    assert len(originals) == len(world.packets) and result["metadata_failures"] == 0
    assert not result["actual_actor_authority_verified"]


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
@pytest.mark.parametrize('state', ['complete','ignored','effect','truncated'])
def test_original_probe_receipts_match_each_original_case_and_keep_original_verdicts(tmp_path,version,state):
    store, evd, result, report, world, prepared = produce(tmp_path,version,state,executor_class=ObservedResponseContentExecutor)
    value = review_response_wire_report(store,report.ref(),evd.ref())
    assert value['wire_cases_correlated_to_original_samples']
    assert value['original_security_verdict'] == result.verdicts.security.value
    assert value['observed_option_field_effects'] == (['return_token_ids'] if state=='effect' else [])
    if state=='ignored':
        assert result.verdicts.security.value!='PASS'
    if state=='effect':
        assert result.verdicts.security.value=='FAIL'
    assert not value['actual_actor_authority_verified'] and not value['native_option_consumption_verified']
    assert not value['actual_client_process_identity_verified'] and not value['undecoded_socket_bytes_verified']
    artifact=next(a for a in evd.artifacts if a.name==ARTIFACT)
    raw=(store.root/artifact.path).read_bytes();packet=json.loads(raw)
    assert len(packet['rows'])==len(world.packets)
    assert 'Authorization' not in raw.decode() and 'EXAMPLE_ROUTE_PRIVATE' not in raw.decode()
    assert not any(k in r for r in packet['rows'] for k in ('body','headers','body_preview','prompt','messages'))


def test_wrapper_is_one_shot_and_preserves_original_runner_return_exception_and_input(tmp_path):
    env,pol,plan,pack,world,cfg=example(tmp_path,'0.5.23')
    executor=ObservedResponseContentExecutor(cfg,runner=world.runner,environ={})
    executor.run(pack.checks['REQ-13'],env,pol.values['REQ-13'],__import__('guard.adapters.openai_engine',fromlist=['SGLangAdapter']).SGLangAdapter(),tmp_path/'work')
    before=len(world.calls)
    with pytest.raises(ValueError,match='ATTEMPT_ALREADY_USED'):
        executor.run(pack.checks['REQ-13'],env,pol.values['REQ-13'],None,tmp_path/'other')
    assert len(world.calls)==before
    prepared=executor.prepare(pack.checks['REQ-13'],env,pol.values['REQ-13'])[3]
    result={'returncode':0,'stdout_bytes':b'[]','capture':{'complete':True}}
    args=['metadata-only'];kwargs={'input_bytes':b'EXAMPLE unchanged'};saved=deepcopy(kwargs)
    recorder=ResponseReceiptRunner(lambda *a,**k:result,prepared,{'engine':'http://127.0.0.2:8000'},probe_source=HTTP_PROBE)
    assert recorder(args,**kwargs) is result and kwargs==saved
    error=TimeoutError('EXAMPLE-not-persisted')
    def failed(*args,**kwargs):raise error
    recorder=ResponseReceiptRunner(failed,prepared,{'engine':'http://127.0.0.2:8000'},probe_source=HTTP_PROBE)
    with pytest.raises(TimeoutError) as caught:recorder(['python','-c',HTTP_PROBE],input_bytes=b'{}')
    assert caught.value is error and b'EXAMPLE-not-persisted' not in canonical_json(recorder.seal())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','body','scope','outcome'])
def test_missing_or_changed_wire_original_never_verifies_same_event(version,damage,tmp_path):
    def transform(name,raw):
        if name!=ARTIFACT:return raw
        if damage=='missing':return None
        packet=json.loads(raw)
        if damage=='body':packet['rows'][0]['probe_body_utf8_sha256']='0'*64
        if damage=='scope':packet['attempt_id']='EXAMPLE-other-attempt'
        if damage=='outcome':packet['rows'][0]['outcome']=[]
        return canonical_json(packet)
    store,evd,result,report,world,_=produce(tmp_path,version,executor_class=ObservedResponseContentExecutor,artifact_transform=transform)
    original=result.content_sha256
    with pytest.raises(ValueError):review_response_wire_report(store,report.ref(),evd.ref())
    assert store.resolve(result.ref()).content_sha256==original
