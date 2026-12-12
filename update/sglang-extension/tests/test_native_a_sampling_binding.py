"""Private real witness and inert class/frame contracts; no engine import/run.

Checked module table entries below are explicit unit specimens. They do not
authenticate actual installed engine/target source or an operating actor.
"""
import sys
import types
import weakref

import pytest
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import fingerprint
from guard_sglang.native_a.sglang_reuse_a_sampling_binding import (
    SglangReuseASamplingBindingProvider,binding_source_release,BATCH,PARAMS,INFO,ORCHESTRATOR,MINIMUM)
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingSite
from test_native_a_native_membership import private_bridge


def fixture(tmp_path,monkeypatch,version):
    member,context,asgi,key=private_bridge(tmp_path,version)
    rid='own-native-sampling-request';assert member.publish(rid,context,asgi)
    source=binding_source_release(version);table={name:dict(source_sha256=pin['sha256'],code_sha256='f'*64)
        for name,pin in source['modules'].items()}
    modules={}
    for name in table:
        module=types.ModuleType(name);monkeypatch.setitem(sys.modules,name,module);modules[name]=module
    class Req:pass
    class ScheduleBatch:pass
    class SamplingParams:pass
    class BatchedPenalizerOrchestrator:
        @property
        def batch(self):pytest.fail('observer invoked native batch property')
        def reqs(self):pytest.fail('observer invoked native reqs() method')
    modules[BATCH].Req=Req;modules[BATCH].ScheduleBatch=ScheduleBatch;modules[PARAMS].SamplingParams=SamplingParams
    modules[ORCHESTRATOR].BatchedPenalizerOrchestrator=BatchedPenalizerOrchestrator
    cls_namespace={'__name__':INFO,'sys':sys,'provider':None,'site':None}
    exec('class SamplingBatchInfo:\n @classmethod\n def from_schedule_batch(cls,batch): return provider(site,sys._getframe())\n',cls_namespace)
    modules[INFO].SamplingBatchInfo=cls_namespace['SamplingBatchInfo']
    minimum_namespace={'__name__':MINIMUM,'sys':sys,'provider':None,'site':None}
    exec('class BatchedMinNewTokensPenalizer:\n def _prepare(self): return provider(site,sys._getframe())\n',minimum_namespace)
    modules[MINIMUM].BatchedMinNewTokensPenalizer=minimum_namespace['BatchedMinNewTokensPenalizer']
    provider=SglangReuseASamplingBindingProvider(version,source_modules=table,membership=member,
        fields=lambda obj:vars(obj),
        context_provider=lambda:context,source_receipt_sha256='a'*64)
    batch=ScheduleBatch();request=Req();request.rid=rid;request.sampling_params=SamplingParams();batch.reqs=[request]
    return member,table,provider,batch,modules,cls_namespace,minimum_namespace


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('minimum',[False,True])
def test_exact_native_witness_maps_actual_batch_row_without_calling_engine_methods_or_sampling_values(
        version,minimum,tmp_path,monkeypatch):
    member,table,provider,batch,modules,namespace,minimum_namespace=fixture(tmp_path,monkeypatch,version)
    if minimum:
        namespace=minimum_namespace;owner=modules[MINIMUM].BatchedMinNewTokensPenalizer()
        owner.orchestrator=modules[ORCHESTRATOR].BatchedPenalizerOrchestrator()
        owner.orchestrator._batch_ref=weakref.ref(batch)
        function=type(owner)._prepare;point='BatchedMinNewTokensPenalizer._prepare';invoke=owner._prepare
    else:
        function=vars(modules[INFO].SamplingBatchInfo)['from_schedule_batch'].__func__
        point='SamplingBatchInfo.from_schedule_batch';invoke=lambda:modules[INFO].SamplingBatchInfo.from_schedule_batch(batch)
    namespace['provider']=provider
    namespace['site']=SglangReuseASamplingSite(version,point,INFO,'b'*64,'c'*64,(),function.__code__)
    rows=invoke();assert len(rows)==1 and rows[0].row_index==0
    assert rows[0].scope_sha256==member.scope_sha256 and rows[0].membership_record_sha256
    assert rows[0].native_request_hmac_sha256==member.capture(provider.context())['value']['native_request_hmac_sha256']
    assert batch.reqs[0].rid not in repr(rows)
    # Unknown and duplicate actual rows cannot inherit that original membership.
    ordinary=modules[BATCH].Req();ordinary.rid='unselected';ordinary.sampling_params=modules[PARAMS].SamplingParams()
    batch.reqs=[ordinary,batch.reqs[0]]
    rows=invoke();assert len(rows)==1 and rows[0].row_index==1
    batch.reqs=[batch.reqs[1],batch.reqs[1]];assert invoke()==()
    table[BATCH]['source_sha256']='0'*64;assert invoke()==()


def test_callable_weakref_alternative_or_missing_source_receipt_is_not_executed_or_accepted(tmp_path,monkeypatch):
    member,table,provider,batch,modules,namespace,minimum_namespace=fixture(tmp_path,monkeypatch,'0.5.23')
    owner=modules[MINIMUM].BatchedMinNewTokensPenalizer();owner.orchestrator=modules[ORCHESTRATOR].BatchedPenalizerOrchestrator()
    def unknown():pytest.fail('observer called unknown weakref-like function')
    owner.orchestrator._batch_ref=unknown
    minimum_namespace['provider']=provider
    minimum_namespace['site']=SglangReuseASamplingSite('0.5.23','BatchedMinNewTokensPenalizer._prepare',MINIMUM,
        'b'*64,'c'*64,(),type(owner)._prepare.__code__)
    assert owner._prepare()==()
