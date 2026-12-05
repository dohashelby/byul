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
        if type(config) is not dict or set(config)-{'gateway_observer'}!=required or config['profile']!=PROFILE:
            raise ValueError('C_ROLE_PROBE_EXPLICIT_SELECTION_REQUIRED')
        validate_scope(config['observation_scope']);self.scope=config['observation_scope'];self.config=config
        self.parent=OwnedRoleRouteExecutor(config['upstream_role'],runner=runner,environ=environ)
        self.gateway_prepared=None
    def prepare(self,check,env,values):
        from .role_authorization import selected
        authorization_selected=selected(check)
        if authorization_selected and 'gateway_observer' not in self.config:
            raise ValueError('C_ROLE_AUTHORIZATION_GATEWAY_OBSERVER_REQUIRED')
        original,policy,target=self.parent.prepare(check,env,values)
        plan=Plan.model_validate(strict_json(dependency(self.config['selected_plan'],self.config['selected_plan_raw_sha256']),limit=2*1024**2))
        selected=plan.item(check.id)
        if (self.scope['engine_version']!=env.engine.version or self.scope['environment_sha256']!=env.content_sha256
                or self.scope['policy_sha256']!=policy.content_sha256 or self.scope['target_sha256']!=sha256_hex(canonical_json(target))
                or not plan.hash_ok() or plan.data_origin is not DataOrigin.EXAMPLE or self.scope['plan_sha256']!=plan.content_sha256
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
        return original,policy,target
    def run(self,check,env,values,adapter,workdir):
        original,policy,target=self.prepare(check,env,values);cfg=original.cfg
        if adapter is None:raise ValueError('C_ROLE_PROBE_ADAPTER_REQUIRED')
        transport=observed_transport(target,env,scope=self.scope,duration=cfg.get('max_duration_seconds',300),
            binary=cfg.get('kubectl_binary','kubectl'),runner=self.parent.runner)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=values,
            timeout=float(cfg.get('request_timeout',3)),allow_mutating=False,keys=original.keys(),
            secrets=[v for v in original.keys().values() if v],cprobe=transport,workdir=Path(workdir),started=utcnow(),
            http_probe_profile=transport.profile)
        # All registered routes, reviewed safe probes, controls, collector and
        # original judge fields remain the unchanged original implementation.
        draft=original._finish(ctx);report=transport.report();capture=transport.base
        from .role_authorization import selected,FIELDS,ARTIFACT,project_authorization,missing_authorization
        from guard.models import Observation
        authorization_selected=selected(check)
        if authorization_selected:
            draft.observations.update({k:Observation.model_validate(v) for k,v in missing_authorization().items()})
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
    from . import role_probe,role_probe_monitor,gateway_auth,gateway_auth_monitor,gateway_auth_collection,role_authorization,gateway_auth_wire,gateway_auth_arrival
    from .asset_sources import vllm_lifecycle_sensor
    return role_route_recipe_files()|{Path(__file__),Path(role_probe.__file__),Path(role_probe_monitor.__file__),Path(vllm_lifecycle_sensor.__file__),
        Path(gateway_auth.__file__),Path(gateway_auth_monitor.__file__),Path(gateway_auth_collection.__file__),Path(role_authorization.__file__),Path(gateway_auth_wire.__file__),Path(gateway_auth_arrival.__file__),
        Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt'}
