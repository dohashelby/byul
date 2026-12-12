"""Exact row revalidation with explicitly EXAMPLE in-memory witness, not Linux IO."""
from dataclasses import replace
import sys
import types

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_binding import (
    SglangReuseASamplingBindingProvider,binding_source_release,INFO,BATCH,PARAMS)
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingRowBinding
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership,fingerprint
from test_native_a_exact_asgi import context


def specimen(monkeypatch,version):
    key=b'OWNED-EXAMPLE-WITNESS-KEY-ONLY-32B!'
    member=object.__new__(SglangReuseANativeMembership)
    member.key=key
    calls=[];ctx=context()
    witness={'scope_sha256':'1'*64,'record_sha256':'2'*64,'producer_authenticated':False}
    def own_witness(rid,current):
        calls.append((rid,current))
        return dict(witness) if rid=='owned-request' and current==ctx else None
    member.witness=own_witness  # Unit instance only: no file/issuer qualification claimed.
    release=binding_source_release(version)
    table={name:dict(source_sha256=pin['sha256'],code_sha256='a'*64) for name,pin in release['modules'].items()}
    modules={}
    for name in table:
        modules[name]=types.ModuleType(name)
        monkeypatch.setitem(sys.modules,name,modules[name])
    class Req:pass
    class ScheduleBatch:pass
    class SamplingParams:
        @property
        def sampling_seed(self):pytest.fail('membership check read sampling value/property')
    class SamplingBatchInfo:
        @classmethod
        def from_schedule_batch(cls,batch):pass
    modules[INFO].SamplingBatchInfo=SamplingBatchInfo
    modules[BATCH].Req=Req;modules[BATCH].ScheduleBatch=ScheduleBatch
    modules[PARAMS].SamplingParams=SamplingParams
    params=SamplingParams();req=Req();req.rid='owned-request';req.sampling_params=params
    batch=ScheduleBatch();batch.reqs=[req]
    code=vars(SamplingBatchInfo)['from_schedule_batch'].__func__.__code__
    site=SglangReuseASamplingSite(version,'SamplingBatchInfo.from_schedule_batch',INFO,
        release['modules'][INFO]['sha256'],'b'*64,(),code)
    frame=types.SimpleNamespace(f_code=code,f_locals=dict(cls=SamplingBatchInfo,batch=batch,reqs=batch.reqs))
    row=SglangReuseASamplingRowBinding(witness['scope_sha256'],fingerprint(key,'native-request','owned-request'),
        witness['record_sha256'],'c'*64,sha256_hex(canonical_json(ctx)),0)
    provider=SglangReuseASamplingBindingProvider(version,source_modules=table,membership=member,
        fields=lambda obj:vars(obj),context_provider=lambda:ctx,source_receipt_sha256='c'*64)
    return provider,site,frame,row,batch,req,params,table,witness,calls,ctx


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_live_member_context_receipt_source_and_native_HMAC_all_match_before_returning_params(monkeypatch,version):
    provider,site,frame,row,batch,req,params,table,witness,calls,ctx=specimen(monkeypatch,version)
    assert provider.selected_sampling_params(site,frame,row) is params
    assert calls==[('owned-request',ctx)]
    assert 'owned-request' not in repr(row) and member_key_not_exposed(row)


def member_key_not_exposed(value):return b'OWNED-EXAMPLE-WITNESS' not in canonical_json(vars(value))


@pytest.mark.parametrize('damage',['scope','native-id','member-record','receipt','context','bool-index','out-of-bound',
    'source','module','point','frame-code','class','batch-type','replaced-list','replaced-row','unselected-request',
    'params-type','witness-unavailable','witness-unreviewed','witness-bool-as-int','stale-export'])
def test_changed_or_unowned_row_never_grants_seed_read_even_at_same_position(monkeypatch,damage):
    provider,site,frame,row,batch,req,params,table,witness,calls,ctx=specimen(monkeypatch,'0.5.23')
    if damage=='scope':row=replace(row,scope_sha256='9'*64)
    elif damage=='native-id':row=replace(row,native_request_hmac_sha256='9'*64)
    elif damage=='member-record':row=replace(row,membership_record_sha256='9'*64)
    elif damage=='receipt':row=replace(row,source_receipt_sha256='9'*64)
    elif damage=='context':row=replace(row,context_sha256='9'*64)
    elif damage=='bool-index':row=replace(row,row_index=False)
    elif damage=='out-of-bound':row=replace(row,row_index=64)
    elif damage=='source':site=replace(site,source_sha256='9'*64)
    elif damage=='module':site=replace(site,module='unselected.module')
    elif damage=='point':site=replace(site,point='Sampler.forward')
    elif damage=='frame-code':frame.f_code=(lambda:None).__code__
    elif damage=='class':frame.f_locals['cls']=type('OtherInfo',(),{})
    elif damage=='batch-type':frame.f_locals['batch']=types.SimpleNamespace(reqs=batch.reqs)
    elif damage=='replaced-list':batch.reqs=list(batch.reqs)
    elif damage=='replaced-row':batch.reqs[0]=object()
    elif damage=='unselected-request':req.rid='not-owned'
    elif damage=='params-type':req.sampling_params=types.SimpleNamespace(sampling_seed=0)
    elif damage=='witness-unavailable':provider.member.witness=lambda *args:None
    elif damage=='witness-unreviewed':witness['extra_claim']=True
    elif damage=='witness-bool-as-int':witness['producer_authenticated']=0
    elif damage=='stale-export':table[PARAMS]['source_sha256']='9'*64
    assert provider.selected_sampling_params(site,frame,row) is None
