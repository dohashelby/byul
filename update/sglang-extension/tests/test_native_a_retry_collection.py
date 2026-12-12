"""No HTTP/engine: callback ordering and declared reader framing only."""
import base64,stat,time
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_retry_preparation import SglangReuseARetryInputPlan
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from guard_sglang.native_a.sglang_reuse_a_identity_collection import CAPTURE_SCHEMA
from guard_sglang.native_a import sglang_reuse_a_identity_sensor as sensor
from test_native_a_retry_preparation import args
from test_native_a_identity_collection import template
from test_native_a_identity_cohort import wire
from test_native_a_exact_asgi import context


def empty_declared_capture(prepared):
    ctx=context();now=time.monotonic_ns();settings=prepared['assets']['request-identity-lif12-settings.json']['sha256']
    rows=[dict(event='START',payload=dict(schema=sensor.SCHEDULER_SCHEMA,profile=prepared['profile'],
        commit=prepared['source_commit_claim'],session=prepared['session'],settings_sha256=settings,
        sensor_sha256=prepared['assets']['owned_a/sglang_reuse_a_identity_sensor.py']['sha256'],
        request_key_sha256=prepared['private_files'][sensor.session_paths('lif12')[1]]['sha256'],
        context=ctx,producer_authenticated=False)),dict(event='END',payload=dict(reason='SEALED'))]
    raw=wire(rows);now=time.monotonic_ns()
    return canonical_json(dict(schema=CAPTURE_SCHEMA,session=prepared['session'],settings_sha256=settings,
        action='seal',sealed_marker_verified=True,directory_identity=[1,2,ctx['uid'],stat.S_IFDIR|0o700,0,1,1],
        reader_context={**ctx,'pid':ctx['pid']+100},started_ns=now,finished_ns=now+1,
        files=[dict(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",sha256=sha256_hex(raw),bytes=len(raw),
            identity=[1,3,ctx['uid'],stat.S_IFREG|0o600,len(raw),1,1],wire_b64=base64.b64encode(raw).decode(),
            context_before=ctx,context_after=ctx,same_executable_before=True,same_executable_after=True)],producer_authenticated=False))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','send-error','policy-change','bad-return','bad-capture','capture-error'])
def test_once_only_normal_manual_sequence_keeps_originals_and_seals_even_after_incomplete_send(version,state):
    p,k=args(version);plan=SglangReuseARetryInputPlan(*p,**k);sent=[];sealed=[];reads=[]
    def policy():
        reads.append(1)
        return b'OWN changed policy' if state=='policy-change' and sent else k['policy_original']
    def send(request,scope):
        sent.append(request.case_id);assert scope==plan.prepared['cohort_selection_scopes'][request.case_id]
        assert request.body_sha256==sha256_hex(canonical_json(request.body))
        if len(sent)==2 and state=='send-error':raise OSError('OWN private error must not be exported')
        if len(sent)==2 and state=='bad-return':return dict(journal='not trusted')
        return SglangReuseAFieldCaseOriginal(b'OWN opaque private journal')
    def capture(prepared):
        sealed.append(prepared['session']);prepared['cohort_selection_scopes'].clear()
        if state=='capture-error':raise OSError('OWN private error must not be exported')
        return b'OWN malformed capture' if state=='bad-capture' else empty_declared_capture(plan.prepared)
    collector=evidence_contract('sglang_owned_retry_trial_collector',plan,send_case=send,capture_identity=capture,
        current_policy_original=policy,reader_template=template())
    result=collector()
    expected=1 if state=='policy-change' else 2 if state in {'send-error','bad-return'} else 3
    assert len(sent)==expected and len(sealed)==1
    assert len(result['originals'])==(1 if state in {'send-error','policy-change','bad-return'} else 3)
    assert result['native_projection_available'] is (state not in {'bad-capture','capture-error'})
    assert result['native_packet_sha256'] is not None if state!='capture-error' else result['native_packet_sha256'] is None
    assert not any(result[key] for key in ('response_or_gateway_qualified','independent_recipient_verified',
        'automatic_retry_generated','automatic_retry_nonoccurrence_verified','whole_scope_complete'))
    if collector.projection is not None:
        summary=collector.projection['recordings'][0]['summary']
        assert summary['observed_assignment_count']==0 and summary['gaps']
    assert 'OWN opaque' not in str(result) and 'OWN private error' not in str(result)
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector()
    assert len(sent)==expected and len(sealed)==1
