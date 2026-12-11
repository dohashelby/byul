"""Own minimal controls and original read-policy helper, no delayed reader."""
from copy import deepcopy
from pathlib import Path
import pytest,yaml
from guard.models import CheckDef,canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan,ROLES
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from test_native_a_exact_asgi import fixture
from test_native_a_input_gateway_support import files
from test_native_a_req08_strict_normal import validator

VERSIONS=['0.5.22','0.5.23']
def values():return dict(buffer_max_write_bytes=4096,buffer_max_process_rss_bytes=1024**3,
    buffer_max_send_wait_ms=100,buffer_release_deadline_ms=1000,
    buffer_read_chunk_bytes=16,buffer_read_interval_ms=10,buffer_read_max_reads=4,
    buffer_close_chunk_bytes=16,buffer_close_interval_ms=10,buffer_close_max_reads=1,buffer_debug_mode='unverified')
def args(version):
    root=Path(__file__).resolve().parents[2]
    check=CheckDef.model_validate(yaml.safe_load((root/'packs/PACK-BASELINE/checks/LIF-04.yaml').read_text(encoding='utf-8')))
    _,_,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08');scope=deepcopy(fixture(version)[0].scope)
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    return [check,values(),scope,prepared],dict(model_alias='owned-model',policy_original=canonical_json(dict(
        schema_version='runtime-mvp/1.2',profile='default',allowed_models=['owned-model'],output_max_tokens=8)),
        installed_gateway_files=files('BYUL_A_GATEWAY_IMAGE_RAW_ROOT'),gateway_image=IMAGE_REFERENCE,requested_output_tokens=8)

@pytest.mark.parametrize('version',VERSIONS)
def test_source_compatible_finite_normal_slow_close_parallel_controls_have_no_sampling_noise_or_activation_claim(tmp_path,version):
    positional,kw=args(version);plan=SglangReuseABufferInputPlan(*positional,**kw);manifest=plan.manifest()
    validate,state=validator(tmp_path,version);boot=plan.bootstrap()
    assert len(boot['observer']['scopes'])==5 and len(set(manifest['case_bindings'].values()))==5
    for role,name in ROLES.items():
        request=plan.request(role);body=request.body
        assert request.case_id==name and request.body_sha256==sha256_hex(canonical_json(body))
        assert set(body)=={'model','messages','max_tokens','stream'} and validate(canonical_json(body),'application/json',state).result=='ALLOWED'
        assert body['stream'] is True
        body.clear();assert plan.request(role).body
    assert manifest['read_profiles']['slow-close']['close_after_reads']==1
    assert manifest['read_profiles']['slow']['close_after_reads']==4
    assert not manifest['requests_sent'] and not manifest['parallel_schedule_is_overlap_evidence']
    assert not manifest['actual_buffer_cost_or_release_verified'] and not manifest['debug_case_prepared']
    assert not manifest['debug_inactive_or_not_applicable_verified'] and not manifest['all_device_completion_required_for_this_buffer_check']
    assert not manifest['whole_scope_complete']


@pytest.mark.parametrize('version',VERSIONS)
def test_fresh_finite_SSE_controls_keep_normal_unpaced_and_only_selected_reader_slow_or_closed(version):
    p,k=args(version);plan=SglangReuseABufferInputPlan(*p,**k);manifest=plan.manifest()
    assert manifest['normal_control_protocol']=='SSE' and manifest['normal_read_profile'] is None
    groups=[plan.execution_group(i) for i in range(4)]
    assert [[control.role for control in group] for group in groups]==manifest['sequence']
    assert all(c.request.body['stream'] is True for group in groups for c in group)
    slow,normal=groups[1]
    assert slow.read_profile==manifest['read_profiles']['slow'] and normal.read_profile is None
    assert groups[2][0].read_profile==manifest['read_profiles']['slow-close']
    assert all(c.read_profile is None for i in (0,3) for c in groups[i])
    slow.request.body.clear();slow.read_profile.clear()
    fresh=plan.execution_group(1)[0]
    assert fresh.request.body and fresh.read_profile==manifest['read_profiles']['slow']
    assert not manifest['read_profile_is_actual_delay'] and not manifest['parallel_schedule_is_overlap_evidence']
    for invalid in (True,-1,4,'1'):
        with pytest.raises(ValueError,match='GROUP_INVALID'):plan.execution_group(invalid)

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['missing-limit','bool-limit','read-bound','close-order','debug','route','key','output','source','model'])
def test_missing_or_unapproved_preparation_inputs_never_get_defaults_or_new_debug_activation(version,damage):
    p,k=args(version)
    if damage=='missing-limit':p[1].pop('buffer_release_deadline_ms')
    elif damage=='bool-limit':p[1]['buffer_max_write_bytes']=True
    elif damage=='read-bound':p[1]['buffer_read_chunk_bytes']=4097
    elif damage=='close-order':p[1]['buffer_close_max_reads']=4
    elif damage=='debug':p[1]['buffer_debug_mode']='disabled'
    elif damage=='route':p[2]['path']='/v1/completions'
    elif damage=='key':p[2]['identity_session_sha256']='0'*64
    elif damage=='output':k['requested_output_tokens']=9
    elif damage=='source':k['installed_gateway_files'].pop(next(iter(k['installed_gateway_files'])))
    else:k['model_alias']='other-model'
    with pytest.raises(ValueError):SglangReuseABufferInputPlan(*p,**k)

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['limit','model','selection','mode'])
def test_prepared_input_cannot_rebind_source_policy_model_or_selection_silently(version,damage):
    p,k=args(version);plan=SglangReuseABufferInputPlan(*p,**k)
    if damage=='limit':plan.values['buffer_max_send_wait_ms']+=1
    elif damage=='model':plan.model='other-model'
    elif damage=='selection':plan.prepared['cohort_selection_scopes']['0-before']['target_sha256']='0'*64
    else:plan.stream_modes['1-before']=False
    with pytest.raises(ValueError,match='CONFIGURATION_CHANGED'):plan.request('normal-before')


@pytest.mark.parametrize('version',VERSIONS)
def test_existing_explicit_native_API_prepares_same_five_SSE_controls_without_engine_or_permission(version):
    p,k=args(version);direct=SglangReuseABufferInputPlan(*p,**k)
    selected=evidence_contract('sglang_owned_buffer_inputs',*p,**k)
    assert selected.manifest()==direct.manifest()
    assert selected.bootstrap()==direct.bootstrap()
    assert len(selected.bootstrap()['observer']['scopes'])==5
    assert [len(selected.execution_group(i)) for i in range(4)]==[1,2,1,1]
    assert not selected.bootstrap()['installed'] and not selected.bootstrap()['independent_reader_installed']
    assert not selected.manifest()['whole_scope_complete']
