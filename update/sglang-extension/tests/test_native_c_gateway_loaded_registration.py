"""EXAMPLE pure-library checks, not an HTTP Gateway or issuer assertion."""
from dataclasses import replace
from types import SimpleNamespace
import json,types,hashlib
import pytest
from test_native_c_gateway_auth_monitor import setup,post,KEY
from guard_sglang.native_c.gateway_loaded_auth import checkpoint_loaded_auth,deployment_asset,recipe_files


def checkpoint(monitor,state,phase='BEFORE_REQUESTS',**kwargs):
    return checkpoint_loaded_auth(monitor,state,phase=phase,
        case_subjects=kwargs.get('subjects',{'normal':'general'}),
        case_routes=kwargs.get('routes',{'normal':'POST /v1/chat/completions'}))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_loaded_state_is_checked_around_unchanged_gate_and_keeps_qualification(version,tmp_path):
    state,monitor,events,scope=setup(tmp_path,version)
    assert monitor.start()['state']=='INSTALLED'
    try:
        assets,metadata=deployment_asset();raw=assets['gateway-loaded-auth.py']
        assert hashlib.sha256(raw).hexdigest()==metadata['sha256']
        deployed=types.ModuleType('owned_deployment_companion')
        exec(compile(raw,'<owned-pinned-companion>','exec',dont_inherit=True),vars(deployed))
        before=deployed.checkpoint_loaded_auth(monitor,state,phase='BEFORE_REQUESTS',
            case_subjects={'normal':'general'},case_routes={'normal':'POST /v1/chat/completions'})
        assert any(p.name=='gateway_loaded_auth.py' for p in recipe_files())
        assert post(state,KEY,'2'*32)[0] is not None
        after=checkpoint(monitor,state,'AFTER_REQUESTS')
        assert before['cases']==after['cases']
        assert before['monotonic_ns']<=after['monotonic_ns']
        assert before['scope_sha256']==monitor.scope_sha256
        for row in (before,after):
            assert row['readiness_only'] and row['same_process_context_checked']
            assert not any(row[k] for k in ('request_decision_observed','producer_authenticated',
                'actual_actor_authority_verified','independent_clock_verified','whole_check_verified'))
        with pytest.raises(ValueError,match='SEQUENCE_CHANGED'):checkpoint(monitor,state,'AFTER_REQUESTS')
        with pytest.raises(ValueError,match='ALREADY_USED'):checkpoint(monitor,state)
        encoded=json.dumps([before,after,events])
        for secret in (KEY,state.path,'inference-subject','viewer-subject',state.principals[0].token_sha256):
            assert secret not in encoded
        # Readiness checks do not fabricate native CALL/RETURN decisions.
        assert len([row for event,row in events if event=='GATEWAY_AUTH_DECISION'])==2
    finally:
        assert monitor.stop()['source_code_unchanged']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('failure',['config','disabled','role','missing','facade','sequence','window','process'])
def test_pretrial_binding_rejects_missing_or_mismatched_loaded_inputs(version,failure,tmp_path,monkeypatch):
    state,monitor,events,scope=setup(tmp_path,version)
    assert monitor.start()['state']=='INSTALLED'
    try:
        kwargs={};phase='BEFORE_REQUESTS'
        if failure=='config':state=replace(state,sha256='0'*64)
        elif failure=='disabled':state=replace(state,principals=(replace(state.principals[0],disabled=True),state.principals[1]))
        elif failure=='role':kwargs={'subjects':{'normal':'admin'}}
        elif failure=='missing':state=replace(state,principals=(state.principals[1],))
        elif failure=='facade':state=SimpleNamespace(**vars(state))
        elif failure=='sequence':phase='AFTER_REQUESTS'
        elif failure=='window':
            import guard_sglang.native_c.gateway_loaded_auth as module
            monkeypatch.setattr(module.time,'monotonic_ns',lambda:scope['window_ns']['end_ns']+1)
        elif failure=='process':monitor.context_provider=lambda:{**scope['context'],'pid':scope['context']['pid']+1}
        with pytest.raises(ValueError):checkpoint(monitor,state,phase,**kwargs)
        assert not hasattr(monitor,'_loaded_auth_registration')
        assert not any(event=='GATEWAY_AUTH_DECISION' for event,row in events)
    finally:monitor.stop()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_after_binding_cannot_change_case_and_stopped_monitor_is_unavailable(version,tmp_path):
    state,monitor,events,scope=setup(tmp_path,version)
    assert monitor.start()['state']=='INSTALLED'
    try:
        checkpoint(monitor,state)
        with pytest.raises(ValueError,match='SEQUENCE_CHANGED'):
            checkpoint(monitor,state,'AFTER_REQUESTS',subjects={'after':'general'},routes={'after':'POST /v1/chat/completions'})
        checkpoint(monitor,state,'AFTER_REQUESTS')
    finally:monitor.stop()
    with pytest.raises(ValueError,match='NOT_CURRENT'):checkpoint(monitor,state)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_checkpoint_return_is_detached_and_after_time_cannot_precede_before(version,tmp_path,monkeypatch):
    state,monitor,events,scope=setup(tmp_path,version)
    assert monitor.start()['state']=='INSTALLED'
    try:
        before=checkpoint(monitor,state)
        before['cases'][0]['roles'].append('not-approved')
        import guard_sglang.native_c.gateway_loaded_auth as module
        with monkeypatch.context() as patch:
            patch.setattr(module.time,'monotonic_ns',lambda:before['monotonic_ns']-1)
            with pytest.raises(ValueError,match='SEQUENCE_CHANGED'):checkpoint(monitor,state,'AFTER_REQUESTS')
        after=checkpoint(monitor,state,'AFTER_REQUESTS')
        assert after['cases'][0]['roles']==['inference']
    finally:monitor.stop()
