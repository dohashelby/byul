"""SGLang opt-in original REQ03 collector with actual response-ID receipts."""
from pathlib import Path
from guard.models import DataOrigin,ORIGIN_STRENGTH,ExecStatus,Plan,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.base import DraftArtifact
from guard.executors.http_common import Ctx,incomplete_artifact_capture
from .role_route_execution import OwnedRoleRouteExecutor,role_route_recipe_files
from .role_probe import validate_scope,observed_transport

PROFILE='sglang-owned-role-route-response-receipts/1'


class ObservedOwnedRoleRouteExecutor:
    name='role_route';version='0.1.0+sglang-original-response-receipts'
    def __init__(self,config,*,runner=None,environ=None):
        required={'profile','upstream_role','observation_scope','selected_plan','selected_plan_raw_sha256'}
        if type(config) is not dict or set(config)-{'gateway_observer','read_controls','normal_handler'}!=required or config['profile']!=PROFILE:
            raise ValueError('C_ROLE_PROBE_EXPLICIT_SELECTION_REQUIRED')
        validate_scope(config['observation_scope']);self.scope=config['observation_scope'];self.config=config
        self.parent=OwnedRoleRouteExecutor(config['upstream_role'],runner=runner,environ=environ)
        self.gateway_prepared=None;self.read_prepared=None;self.native_http_prepared=None;self.native_live_inputs=None;self.native_expected_subject=None
    def prepare(self,check,env,values):
        from .role_authorization import selected
        authorization_selected=selected(check)
        from .management_read_verdict import selected as read_selected,validate_policy as validate_read_policy,META
        read_verdict_selected=read_selected(check)
        if read_verdict_selected:
            validate_read_policy(values)
            if 'read_controls' not in self.config:raise ValueError('C_READ_VERDICT_SOURCE_CONFIGURATION_REQUIRED')
        if authorization_selected and 'gateway_observer' not in self.config:
            raise ValueError('C_ROLE_AUTHORIZATION_GATEWAY_OBSERVER_REQUIRED')
        from .native_handler_verdict import selected as native_selected,META as NATIVE_META
        native_verdict_selected=native_selected(check)
        if native_verdict_selected and 'normal_handler' not in self.config:raise ValueError('C_NATIVE_VERDICT_SOURCE_CONFIGURATION_REQUIRED')
        original,policy,target=self.parent.prepare(check,env,values)
        plan=Plan.model_validate(strict_json(dependency(self.config['selected_plan'],self.config['selected_plan_raw_sha256']),limit=2*1024**2))
        selected=plan.item(check.id)
        if (self.scope['engine_version']!=env.engine.version or self.scope['environment_sha256']!=env.content_sha256
                or self.scope['policy_sha256']!=policy.content_sha256 or self.scope['target_sha256']!=sha256_hex(canonical_json(target))
                or not plan.hash_ok() or self.scope['plan_sha256']!=plan.content_sha256
                or plan.inputs.policy!=policy.ref() or env.ref() not in plan.inputs.environments
                or not selected.selected or selected.check_revision!=check.revision or selected.executor!=self.name):
            raise ValueError('C_ROLE_PROBE_APPROVAL_SCOPE_CHANGED')
        if 'gateway_observer' in self.config:
            from .gateway_auth_collection import gateway_reader
            value=self.config['gateway_observer']
            if type(value) is not dict or set(value)!={'preparation','preparation_raw_sha256'}:raise ValueError('C_ROLE_PROBE_GATEWAY_PREPARATION_REQUIRED')
            prepared=strict_json(dependency(value['preparation'],value['preparation_raw_sha256']),limit=65536)
            gateway_reader(prepared,env=env,policy=policy)
            if any(prepared['scope'][k]!=self.scope[k] for k in ('engine_version','environment_sha256','policy_sha256','plan_sha256','target_sha256','attempt_sha256')):
                raise ValueError('C_ROLE_PROBE_GATEWAY_ATTEMPT_CHANGED')
            self.gateway_prepared=prepared
        if 'read_controls' in self.config:
            from .gateway_read_effects import validate_prepared
            from .management_read_controls import PROFILE as READ_PROFILE,prepare_controls
            value=self.config['read_controls']
            if (self.gateway_prepared is None or type(value) is not dict or set(value)!={'profile','paths','prepared','prepared_sha256'}
                    or value['profile']!=READ_PROFILE):raise ValueError('C_READ_CONTROLS_PREPARATION_REQUIRED')
            prepare_controls(value['paths'])
            read=strict_json(dependency(value['prepared'],value['prepared_sha256']),limit=65536)
            validate_prepared(read,self.gateway_prepared,env=env,policy=policy)
            if read['config']['paths']!=sorted(value['paths']):raise ValueError('C_READ_CONTROLS_PATH_SCOPE_CHANGED')
            if read_verdict_selected and getattr(check,META)['paths']!=sorted(value['paths']):raise ValueError('C_READ_VERDICT_PATH_SCOPE_CHANGED')
            self.read_prepared=read
        if 'normal_handler' in self.config:
            if self.gateway_prepared is None:raise ValueError('C_NATIVE_ROLE_GATEWAY_OBSERVER_REQUIRED')
            from .native_handler_role import prepare_inputs
            config=self.config['normal_handler']
            self.native_http_prepared=prepare_inputs(config,scope=self.scope,env=env,policy=policy)
            if config['profile']=='sglang-role-native-handler-live/1':
                from .native_role_collection import prepare_live_inputs
                self.native_live_inputs=prepare_live_inputs(config,scope=self.scope,env=env,policy=policy)
            if native_verdict_selected and getattr(check,NATIVE_META)['logical_id_sha256']!=config['logical_id_sha256']:
                raise ValueError('C_NATIVE_VERDICT_LOGICAL_REQUEST_CHANGED')
            if native_verdict_selected:
                from .native_handler_verdict import normal_input
                control=normal_input(check,config['logical_id_sha256'])
                if control['path_sha256']!=self.native_http_prepared['scope']['path_sha256']:raise ValueError('C_NATIVE_VERDICT_NORMAL_PATH_CHANGED')
                self.native_expected_subject=control['as_role']
        return original,policy,target
    def run(self,check,env,values,adapter,workdir):
        original,policy,target=self.prepare(check,env,values);cfg=original.cfg
        if adapter is None:raise ValueError('C_ROLE_PROBE_ADAPTER_REQUIRED')
        transport=observed_transport(target,env,scope=self.scope,duration=cfg.get('max_duration_seconds',300),
            binary=cfg.get('kubectl_binary','kubectl'),runner=self.parent.runner)
        admission_packet=None;trial_packet=None;source_admission_failed=False
        if self.native_live_inputs is not None:
            import math
            from .native_role_collection import capture_metadata
            from guard.executors.base import EvidenceDraft
            from guard.models import NormalControl,Observation
            Path(workdir).mkdir(parents=True,exist_ok=True)
            try:
                trial_packet,summary,_=capture_metadata(transport,self.native_live_inputs['prepared'],self.native_live_inputs['live'],
                    env=env,policy=policy,mode='prepare',logical_id_sha256=self.config['normal_handler']['logical_id_sha256'],
                    min_remaining_seconds=math.ceil(cfg.get('max_duration_seconds',300)))
                state=summary['window_state'];ready=summary['trial_preparation_current_and_exclusive_recorded']
            except (OSError,ValueError,RuntimeError):
                state='SOURCE_ADMISSION_OR_CURRENT_WINDOW_UNVERIFIED';ready=False
            if not ready:
                artifacts=[]
                if trial_packet is not None:
                    output=Path(workdir)/'sglang-role-native-preflight.json';output.write_bytes(canonical_json(trial_packet))
                    artifacts.append(DraftArtifact(name=output.name,path=output,collector=self.name+'/'+self.version))
                return EvidenceDraft(status=ExecStatus.ABORTED,data_origin=DataOrigin.EXAMPLE,
                    normal_control=NormalControl(attempted=False,succeeded=False),
                    challenges=[{'step':s,'attempted':False} for s in check.challenge_steps],
                    observations={o.key:Observation(value=None,collected=False) for o in check.required_observations},artifacts=artifacts,
                    abort_reason='SGLANG_NATIVE_ROLE_PRE_DISPATCH_'+state,config={'sglang_owned_profile':PROFILE,
                        'native_pre_dispatch_state':state,'requests_dispatched':False,'source_qualification_complete':False},
                    started_at=utcnow(),finished_at=utcnow())
            def admit_external():
                nonlocal admission_packet,source_admission_failed
                try:
                    admission_packet,admitted,_=capture_metadata(transport,self.native_live_inputs['prepared'],self.native_live_inputs['live'],
                        env=env,policy=policy,mode='admit',logical_id_sha256=self.config['normal_handler']['logical_id_sha256'],
                        min_remaining_seconds=math.ceil(cfg.get('max_duration_seconds',300)))
                    if not admitted['admission_current_and_exclusive_recorded']:raise ValueError('C_NATIVE_EXTERNAL_ADMISSION_UNVERIFIED')
                except (OSError,ValueError,RuntimeError):
                    source_admission_failed=True;raise
            transport.base.before_external=admit_external
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=values,
            timeout=float(cfg.get('request_timeout',3)),allow_mutating=False,keys=original.keys(),
            secrets=[v for v in original.keys().values() if v],cprobe=transport,workdir=Path(workdir),started=utcnow(),
            http_probe_profile=transport.profile)
        # All registered routes, reviewed safe probes, controls, collector and
        # original judge fields remain the unchanged original implementation.
        try:draft=original._finish(ctx)
        except (OSError,ValueError,RuntimeError):
            if not source_admission_failed:raise
            artifacts=[]
            for name,packet in [('sglang-role-native-trial-preparation.json',trial_packet),('sglang-role-native-admission-failure.json',admission_packet)]:
                if packet is not None:
                    output=Path(workdir)/name;output.write_bytes(canonical_json(packet));artifacts.append(DraftArtifact(name=name,path=output,collector=self.name+'/'+self.version))
            return EvidenceDraft(status=ExecStatus.ABORTED,data_origin=DataOrigin.EXAMPLE,normal_control=NormalControl(attempted=False,succeeded=False),
                observations={o.key:Observation(value=None,collected=False) for o in check.required_observations},
                challenges=[{'step':s,'attempted':False} for s in check.challenge_steps],artifacts=artifacts,
                abort_reason='SGLANG_NATIVE_ROLE_EXTERNAL_ADMISSION_UNVERIFIED',config={'external_requests_dispatched':False,
                    'trusted_controls_may_have_run':True,'original_collector_completed':False},started_at=utcnow(),finished_at=utcnow())
        controls=None
        if admission_packet is not None:
            output=Path(workdir)/'sglang-role-native-preflight.json';output.write_bytes(canonical_json(admission_packet))
            draft.artifacts.append(DraftArtifact(name=output.name,path=output,collector=self.name+'/'+self.version))
        if self.read_prepared is not None:
            from .management_read_controls import run_controls
            controls=run_controls(ctx,self.config['read_controls']['paths'])
            output=Path(workdir)/'sglang-management-read-controls.json';output.write_bytes(canonical_json(controls))
            draft.artifacts.append(DraftArtifact(name=output.name,path=output,collector=self.name+'/'+self.version))
        report=transport.report();capture=transport.base
        from .role_authorization import selected,FIELDS,ARTIFACT,project_authorization,missing_authorization
        from guard.models import Observation
        authorization_selected=selected(check)
        if authorization_selected:
            draft.observations.update({k:Observation.model_validate(v) for k,v in missing_authorization().items()})
        from .management_read_verdict import selected as read_selected,FIELDS as READ_FIELDS,project_read_observations
        read_verdict_selected=read_selected(check)
        if read_verdict_selected:
            draft.observations.update({key:Observation(value=None,collected=False) for key in READ_FIELDS})
        from .native_handler_verdict import selected as native_selected,FIELD as NATIVE_FIELD,project_observation
        native_verdict_selected=native_selected(check)
        if native_verdict_selected:draft.observations[NATIVE_FIELD]=Observation(value=None,collected=False)
        draft.cleanup_errors.extend(report['cleanup_errors'])
        draft.data_origin=min(draft.data_origin,DataOrigin.EXAMPLE,key=lambda v:ORIGIN_STRENGTH[v])
        complete=bool(capture.receipts and capture.losses==0 and not report['collection_gap']
            and all(r['source_receipt_closed'] for r in capture.receipts))
        draft.config.update({'sglang_owned_profile':PROFILE,'selected_policy_ref':policy.ref().model_dump(mode='json'),
            'observation_scope_sha256':validate_scope(self.scope),'auth_response_receipts_complete':complete,
            'original_probe_behavior_and_judge_preserved':True,'actual_authorization_or_issuer_verified':False})
        document={'schema':'guard-sglang-role-response-receipts/1','scope':self.scope,'scope_sha256':validate_scope(self.scope),
            'transport':report,'receipts':capture.receipts,'metadata_losses':capture.losses,
            'all_actual_response_ids_captured':complete,'producer_authenticated':False,'whole_check_verified':False}
        path=Path(workdir)/'sglang-role-response-receipts.json'
        try:
            path.write_bytes(canonical_json(document));draft.artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        except (OSError,ValueError):return incomplete_artifact_capture(draft)
        if self.gateway_prepared is not None:
            from .gateway_auth_collection import capture_gateway
            from .role_probe import join_role_gateway_auth
            try:
                packet,summary,raws=capture_gateway(transport,self.gateway_prepared,env=env,policy=policy)
                if len(raws)!=1:raise ValueError('C_ROLE_PROBE_GATEWAY_RECORDING_NOT_UNIQUE')
                gateway_raw=next(iter(raws.values()))
                joined=join_role_gateway_auth(path.read_bytes(),gateway_raw,self.gateway_prepared,env=env,policy=policy)
                from .gateway_auth_arrival import selection,review_gateway_arrivals,ARTIFACT as ARRIVALS
                arrivals=review_gateway_arrivals(canonical_json(packet),self.gateway_prepared,env=env,policy=policy,
                    event_keys=selection(packet,summary))
                for name,body in [('sglang-gateway-auth-capture.json',canonical_json(packet)),
                    ('sglang-gateway-auth-original.jsonl',gateway_raw),('sglang-gateway-auth-preparation.json',canonical_json(self.gateway_prepared)),
                    ('sglang-role-gateway-auth-join.json',canonical_json(joined)),(ARRIVALS,canonical_json(arrivals))]:
                    output=Path(workdir)/name;output.write_bytes(body)
                    draft.artifacts.append(DraftArtifact(name=name,path=output,collector=self.name+'/'+self.version))
                complete=bool(complete and summary['all_current_process_contexts_verified'] and summary['all_source_recordings_complete']
                    and joined['all_captured_pairs_correlated'] and joined['all_approved_subject_inputs_matched'])
                draft.config['gateway_auth_source_pairs_complete']=complete
                if self.native_http_prepared is not None:
                    from .native_handler_role import read_bundle,review_bundle,attach_bundle
                    cfg=self.config['normal_handler']
                    if self.native_live_inputs is not None:
                        from .native_role_collection import collect_live_bundle
                        def stage(name,raw):
                            output=Path(workdir)/('sglang-role-stage-'+name+'.json')
                            with output.open('xb') as stream:stream.write(raw)
                            draft.artifacts.append(DraftArtifact(name=output.name,path=output,collector=self.name+'/'+self.version))
                        bundle=collect_live_bundle(transport,self.native_live_inputs,admission_packet,trial_packet,role_client_raw=path.read_bytes(),
                            gateway_raw=gateway_raw,gateway_prepared=self.gateway_prepared,env=env,policy=policy,
                            logical_id_sha256=cfg['logical_id_sha256'],on_stage=stage)
                    else:bundle=read_bundle(cfg,self.native_http_prepared,scope=self.scope)
                    review=review_bundle(bundle,role_client_raw=path.read_bytes(),gateway_raw=gateway_raw,gateway_prepared=self.gateway_prepared,
                        gateway_packet=packet,env=env,policy=policy,logical_id_sha256=cfg['logical_id_sha256'])
                    attach_bundle(draft,bundle,review,workdir,collector=self.name+'/'+self.version)
                    complete=bool(complete and review['normal_gateway_actor_to_native_handler_join_verified'])
                    if native_verdict_selected:
                        observed=project_observation(review,expected_subject_label=self.native_expected_subject)
                        draft.observations.update({k:Observation.model_validate(v) for k,v in observed.items()})
                        complete=bool(complete and observed[NATIVE_FIELD]['collected'])
                    draft.config['normal_native_handler_source_observations_consumed']=native_verdict_selected
                if self.read_prepared is not None:
                    from .gateway_read_effects import capture_read_effects,join_read_effects,ARTIFACT as READ_JOIN
                    effect_packet,_,effect_raws=capture_read_effects(transport,self.read_prepared,self.gateway_prepared,env=env,policy=policy)
                    if len(effect_raws)!=1:raise ValueError('C_READ_CONTROLS_ORIGINAL_NOT_UNIQUE')
                    effect_join=join_read_effects(path.read_bytes(),gateway_raw,packet,effect_packet,self.read_prepared,self.gateway_prepared,
                        env=env,policy=policy,selected_logical_ids=controls['selected_logical_ids'])
                    for name,body in [('sglang-gateway-read-effects-capture.json',canonical_json(effect_packet)),
                            ('sglang-gateway-read-effects-original.jsonl',next(iter(effect_raws.values()))),
                            ('sglang-gateway-read-effects-preparation.json',canonical_json(self.read_prepared)),(READ_JOIN,canonical_json(effect_join))]:
                        output=Path(workdir)/name;output.write_bytes(body)
                        draft.artifacts.append(DraftArtifact(name=name,path=output,collector=self.name+'/'+self.version))
                    complete=bool(complete and effect_join['selected_read_controls_complete'])
                    draft.config['selected_management_read_effects_complete']=effect_join['selected_read_controls_complete']
                    if read_verdict_selected:
                        observed=project_read_observations(effect_join,self.config['read_controls']['paths'],values)
                        draft.observations.update({key:Observation.model_validate(value) for key,value in observed.items()})
                        draft.config['management_read_source_verdict_observations_consumed']=True
                if authorization_selected:
                    authorization=project_authorization(joined,summary,receipts_complete=document['all_actual_response_ids_captured'])
                    output=Path(workdir)/ARTIFACT;output.write_bytes(canonical_json(authorization))
                    draft.artifacts.append(DraftArtifact(name=ARTIFACT,path=output,collector=self.name+'/'+self.version))
                    draft.observations.update({k:Observation.model_validate(v) for k,v in authorization['observations'].items()})
                    draft.config['sglang_role_authorization_profile']=authorization['profile']
            except (OSError,ValueError,RuntimeError):
                complete=False;draft.config['gateway_auth_source_pairs_complete']=False
                draft.config['gateway_auth_collection_state']='CAPTURE_OR_CURRENT_SOURCE_UNVERIFIED'
        if not complete:
            draft.status=ExecStatus.ABORTED
            draft.abort_reason='; '.join(x for x in (draft.abort_reason,'SGLANG_ROLE_RESPONSE_RECEIPTS_INCOMPLETE') if x)
        return draft


def observed_role_route_factory(config):
    if type(config) is not dict or type(config.get('role_route')) is not dict:raise ValueError('C_ROLE_PROBE_EXPLICIT_SELECTION_REQUIRED')
    return ObservedOwnedRoleRouteExecutor(config['role_route'])


def observed_role_route_recipe_files():
    from . import role_probe,role_probe_monitor,gateway_auth,gateway_auth_monitor,gateway_auth_collection,role_authorization,gateway_auth_wire,gateway_auth_arrival,gateway_read_effects,gateway_read_effect_sensor,gateway_read_effect_wire,management_read_controls,management_read_verdict
    from .asset_sources import vllm_lifecycle_sensor
    from . import native_handler,native_handler_role,native_handler_verdict
    from .native_role_collection import recipe_files as native_collection_files
    return role_route_recipe_files()|{Path(__file__),Path(role_probe.__file__),Path(role_probe_monitor.__file__),Path(vllm_lifecycle_sensor.__file__),
        Path(gateway_auth.__file__),Path(gateway_auth_monitor.__file__),Path(gateway_auth_collection.__file__),Path(role_authorization.__file__),Path(gateway_auth_wire.__file__),Path(gateway_auth_arrival.__file__),
        *[Path(m.__file__) for m in (gateway_read_effects,gateway_read_effect_sensor,gateway_read_effect_wire,management_read_controls,management_read_verdict)],
        *native_handler.recipe_files(),*native_collection_files(),Path(native_handler_role.__file__),Path(native_handler_verdict.__file__),
        Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt'}
