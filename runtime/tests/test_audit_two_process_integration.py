"""Two concurrent real Python processes, actual pickle/I/O, synthetic engine and kernel identities."""
from copy import deepcopy
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence
from serving_runtime.observation.request_attribution import project_request_attribution
from serving_runtime.observation.store import JsonlStore
from test_plugin_attribution import _gateway_pair, _tetragon_event


@pytest.fixture(scope="module")
def evidence(tmp_path_factory):
    root=tmp_path_factory.mktemp("two-local-python-processes")
    helper=Path(__file__).parent/"fixtures/audit/harmless_engine.py"
    children=[]
    try:
        for engine,pod,gateway,native in [("vllm","synthetic-pod-a","a"*32,"chatcmpl-"+"a"*32+"-12345678"),
                                          ("sglang","synthetic-pod-b","b"*32,"c"*32)]:
            children.append(subprocess.Popen([sys.executable,"-B",str(helper),str(root/engine),engine,pod,gateway,native],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
                env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"}))
        for child in children:
            assert json.loads(child.stdout.readline())["phase"]=="ready"
        for child in children:
            child.stdin.write("go\n");child.stdin.flush()
        # Both request/worker contexts have entered before either performs I/O.
        for child in children:
            assert json.loads(child.stdout.readline())["phase"]=="entered"
        for child in children:
            child.stdin.write("release\n");child.stdin.flush()
        summaries=[]
        for child in children:
            out,error=child.communicate(timeout=15)
            assert child.returncode==0,error
            summary=json.loads(out)
            summary["records"]=[json.loads(line) for line in Path(summary["log"]).read_text().splitlines()]
            summaries.append(summary)
        assert summaries[0]["pid"]!=summaries[1]["pid"]
        yield root,summaries
    finally:
        for child in children:
            if child.poll() is None:
                child.kill();child.communicate(timeout=5)


def file_event(summary,record,rule,access):
    name={"TG-CODE-01":"code","TG-SECRET-01":"secret","TG-ASSET-01":"asset"}[rule]
    start=datetime.fromisoformat(record["detail"]["started_at"])
    end=datetime.fromisoformat(record["wall"])
    at=start+(end-start)/2
    event=_tetragon_event(at,event_key=hashlib.sha256((summary["pod"]+rule).encode()).hexdigest(),
                          at_s=0,pid=summary["pid"],tid=summary["tid"],pod_uid=summary["pod"])
    event.update(data_origin="synthetic",kind="file_access",event_kind="file_access",event_type="file_access",
        rule_id=rule,access=access,action_mode="monitor",container_pid=summary["pid"],path=summary["paths"][name])
    event["identity"]["ns_pid"]=summary["pid"]
    event["pod"]["pod"]="synthetic-"+summary["engine"]
    if rule=="TG-CODE-01":
        event["code_load_verdict"]="detected"
    return event,at


def direct(summary):
    return [row for row in summary["records"] if row.get("audit_event","").startswith("byul.file.") and row["scope"]=="request"]


def test_actual_pickle_and_worker_stage_remain_separate_for_both_processes(evidence):
    _,summaries=evidence
    for summary in summaries:
        rows=[row for row in summary["records"] if row.get("audit_event")=="pickle.find_class"]
        assert [row["scope"] for row in rows]==["startup","batch","request","background"]
        assert all(row["gateway_request_id"] is None for row in rows if row["scope"]!="request")
        assert rows[2]["gateway_request_id"]==(summary["request_id"] if summary["engine"]=="vllm" else None)
        assert rows[2]["tid"]==summary["tid"]
        span,=[row for row in summary["records"] if row.get("stage")=="tokenize"]
        assert span["outcome"]=="ok" and span["tid"]==summary["tid"] and span["input_bytes"]>0
        assert "SYNTHETIC_PICKLE_BODY_NEVER_AUDIT" not in Path(summary["log"]).read_text()
        assert len(direct(summary))==3


@pytest.mark.parametrize(("rule","access","operation"),[("TG-CODE-01","open","read"),("TG-SECRET-01","read","read"),("TG-ASSET-01","write","write")])
def test_two_pod_file_incidents_resolve_distinct_final_auth(evidence,tmp_path,rule,access,operation):
    _,summaries=evidence
    records=[row for summary in summaries for row in summary["records"]]
    store=JsonlStore(tmp_path/"gateway.jsonl")
    events=[]
    principals={}
    for number,summary in enumerate(summaries):
        record=next(row for row in direct(summary) if row["audit_event"]=="byul.file."+operation and
            row["detail"]["target_sha256"]==hashlib.sha256(summary["paths"][{"TG-CODE-01":"code","TG-SECRET-01":"secret","TG-ASSET-01":"asset"}[rule]].encode()).hexdigest())
        event,at=file_event(summary,record,rule,access)
        events.append(event)
        for rid,native,principal in [(summary["request_id"],summary["native"],"synthetic-account-"+str(number)),
                                     (str(number+5)*32,"d"*32,"synthetic-normal-"+str(number))]:
            pair=_gateway_pair(at,request_id=rid,upstream_id="chatcmpl-"+rid,start_s=-2,end_s=2,pod_uid=summary["pod"])
            pair[1]["delivery"]["backend_pod"]["pod_name"]="synthetic-"+summary["engine"]
            if summary["engine"]=="sglang":
                for row in pair: row["backend_kind"]="sglang"
                pair[1]["delivery"]["sglang_response_rid"]=native
            pair[1]["auth"]={"state":"authenticated","principal_id":principal}
            principals[rid]=principal
            for row in pair: store.append(row)
    # Production deliberately excludes events labelled synthetic. Keep this
    # negative contract, then separately exercise the live-envelope branch with
    # explicit in-memory test fixtures, never a real kernel capture.
    excluded=project_request_attribution(events,store,audit_bundle=(records,{}))
    assert all(row["request_attribution"]["request"]["reason"]=="non_production_event" for row in excluded)
    live_shape=[{**event,"data_origin":"real","test_fixture":"synthetic_tetragon_envelope"} for event in events]
    projected=project_request_attribution(live_shape,store,audit_bundle=(records,{}))
    finals={row["request_id"]:row for row in store.read_all()[0] if row["phase"]=="final"}
    for event,summary in zip(projected,summaries):
        attribution=event["request_attribution"]["request"]
        assert attribution["candidate_count"]==2
        proof=attribution["attribution_evidence"]
        assert proof["tier"]=="plugin_matched",proof
        rid=proof["plugin_match"]["request_id"]
        assert rid==summary["request_id"]
        assert finals[rid]["auth"]["principal_id"]==principals[summary["request_id"]]
        assert finals[rid]["delivery"]["backend_pod"]["pod_uid"]==summary["pod"]


def test_wrong_pod_pid_path_batch_pickle_and_partial_evidence_never_sole(evidence):
    _,summaries=evidence
    first,second=summaries
    records=[row for summary in summaries for row in summary["records"]]
    candidates=[{"request_id":summary["request_id"],"upstream_request_id":"chatcmpl-"+summary["request_id"],
                 "sglang_response_rid":summary["native"] if summary["engine"]=="sglang" else None} for summary in summaries]
    record=next(row for row in direct(first) if row["detail"]["access"]=="write")
    event,at=file_event(first,record,"TG-ASSET-01","write")
    def match(ev=event,rows=records,coverage=None):
        return build_plugin_attribution_evidence(ev,candidates,rows,at,at,coverage=coverage)["plugin_match"]
    assert match()["request_id"]==first["request_id"]
    wrong=deepcopy(event);wrong["identity"]["pod_uid"]=second["pod"]
    assert match(wrong) is None
    wrong=deepcopy(event);wrong["container_pid"]=second["pid"];wrong["identity"]["ns_pid"]=second["pid"]
    assert match(wrong) is None
    assert match({**event,"path":second["paths"]["asset"]}) is None
    assert match(rows=[row for row in records if row.get("audit_event")=="pickle.find_class"]) is None
    assert match(rows=[record,{**record,"scope":"batch","batch_request_ids":[first["native"],second["native"]]}]) is None
    assert match(rows=[record,dict(record)]) is None
    assert match(coverage={"gateway_window_incomplete":True}) is None
    assert match(coverage={"truncated":True}) is None


def test_same_container_pid_and_path_are_separated_by_pod_and_native_id(evidence):
    # Namespace PID/path/time collisions are synthetic mutations of actual
    # local audit records; no container namespace or kernel event is claimed.
    _,summaries=evidence
    first,second=summaries
    originals=[next(row for row in direct(summary) if row["detail"]["access"]=="write") for summary in summaries]
    event,at=file_event(first,originals[0],"TG-ASSET-01","write")
    common_path="/synthetic/shared-model.bin"
    event.update(path=common_path,container_pid=1)
    event["identity"]["ns_pid"]=1
    records=[]
    for row in originals:
        copy=deepcopy(row)
        copy.update(pid=1,wall=originals[0]["wall"])
        copy["detail"].update(started_at=originals[0]["detail"]["started_at"],
            target_sha256=hashlib.sha256(common_path.encode()).hexdigest())
        records.append(copy)
    candidates=[{"request_id":summary["request_id"],"upstream_request_id":"chatcmpl-"+summary["request_id"],
                 "sglang_response_rid":summary["native"] if summary["engine"]=="sglang" else None} for summary in summaries]
    for summary in summaries:
        scoped=deepcopy(event)
        scoped["identity"]["pod_uid"]=summary["pod"]
        matched=build_plugin_attribution_evidence(scoped,candidates,records,at,at)
        assert matched["plugin_match"]["request_id"]==summary["request_id"]
    unknown=deepcopy(event);unknown["identity"].pop("pod_uid")
    assert build_plugin_attribution_evidence(unknown,candidates,records,at,at)["plugin_match"] is None
    clashing=deepcopy(candidates)
    clashing[0]["upstream_request_id"]=second["native"]
    scoped=deepcopy(event);scoped["identity"]["pod_uid"]=second["pod"]
    assert build_plugin_attribution_evidence(scoped,clashing,records,at,at)["plugin_match"] is None
