"""REQ06 same public CLI, isolated owned Responses and declared HTTP effects."""
from pathlib import Path

from guard.adapters.vllm_stored_responses import REVIEWED_SOURCES, reviewed_receipt_sources
from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from guard.runtime.kubernetes_stored_responses import KubernetesStoredResponsesHTTP,HTTP_PROFILE
from .base import DraftArtifact, EvidenceDraft, record_origin_ceiling
from .http_common import Ctx,HttpCheckExecutor,incomplete_artifact_capture
from .stored_response_contract import (PROFILE, RECEIPT_BINDING, RECEIPT_ONLY, RECEIPT_SETTING,
                                       normalize_policy, stamp, validate_read_receipt)


class KubernetesStoredResponsesExecutor(HttpCheckExecutor):
    name='stored_responses';version='0.1.0';requires_roles=True;requires_route_scope=False;functional_via='gateway'

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target=expected_target_sha256
        if type(cfg) is dict and cfg.get(RECEIPT_ONLY) is True:
            self.version = '0.1.1+owner-read-receipt'
            self.requires_roles = False

    def keys(self):
        if self.cfg.get(RECEIPT_ONLY) is True:
            return {}
        return super().keys()

    def validate_policy(self,check,values):
        if check.id!='REQ-06' or getattr(check,'collection_profile',None)!=PROFILE:raise ValueError('STORED_RESPONSE_PROFILE_UNSUPPORTED')
        if RECEIPT_ONLY in self.cfg or RECEIPT_SETTING in self.cfg:
            receipt = self.cfg.get(RECEIPT_SETTING)
            if (self.cfg.get(RECEIPT_ONLY) is not True or type(receipt) is not dict or type(values) is not dict
                    or set(self.cfg) - {'target', RECEIPT_ONLY, RECEIPT_SETTING, 'kubectl_binary', 'max_duration_seconds'}
                    or values.get(RECEIPT_BINDING) != sha256_hex(canonical_json(receipt))):
                raise ValueError('STORED_RESPONSE_RECEIPT_SCOPE_INVALID')
            claimed_sources = {name: values.get(f'stored_{name}_source_sha256') for name in REVIEWED_SOURCES}
            normalize_policy(values, None, reviewed_sources=claimed_sources, receipt_only=True)
            return
        normalize_policy(values,self.roles())

    def _receipt_inputs(self, env, values, now, *, expected_target_sha256=None):
        from guard.adapters.vllm_file_read_sensor import dependency

        start, end, scope = normalize_policy(values, None, reviewed_sources=reviewed_receipt_sources(env), receipt_only=True)
        target = strict_json(dependency(self.cfg['target'], None), limit=65536)
        digest = sha256_hex(canonical_json(target))
        pins = [pin for pin in (self.expected_target, expected_target_sha256) if pin is not None]
        if (type(target) is not dict or target.get('lab') is not False or not pins or any(pin != digest for pin in pins)
                or digest != values['stored_target_sha256'] or env.ref().sha256 != values['stored_environment_sha256']
                or not start <= now <= end):
            raise ValueError('STORED_RESPONSE_RECEIPT_CONFIGURATION_INVALID')
        transport = KubernetesRoutesHTTP(target, env, duration=self.cfg.get('max_duration_seconds',300),
                                         binary=self.cfg.get('kubectl_binary','kubectl'), runner=self.runner)
        if 'direct' in scope['origins'] and target['direct_targets'] != [{'origin':'external','url':transport.engine.geturl()}]:
            raise ValueError('STORED_RESPONSE_RECEIPT_CONFIGURATION_INVALID')
        owner_started_at = max(stamp(transport.binding[role]['started_at'])
                               for role in ('engine','probe','external_probe','gateway'))
        receipt = self.cfg[RECEIPT_SETTING]
        reads = validate_read_receipt(receipt, env, values, scope, owner_started_at=owner_started_at, checked_at=now)
        if now - stamp(receipt['recorded_at']) > end - start:
            raise ValueError('STORED_RESPONSE_RECEIPT_TIME_UNVERIFIED')
        return transport, reads, end

    def prepared_receipt_only(self, check, env, values, *, expected_target_sha256=None, checked_at=None):
        self.validate_policy(check, values)
        if self.cfg.get(RECEIPT_ONLY) is not True:
            raise ValueError('STORED_RESPONSE_RECEIPT_SCOPE_INVALID')
        self._receipt_inputs(env, values, utcnow() if checked_at is None else checked_at,
                             expected_target_sha256=expected_target_sha256)

    def _run_receipt_only(self, env, values, workdir):
        started = utcnow()
        transport, reads, end = self._receipt_inputs(env, values, started)
        gap = None
        try:
            # Check the present owner identities through the existing metadata-only verification.
            transport._verify()
            if utcnow() > end:
                gap = 'STORED_RESPONSE_RECEIPT_READ_OUTSIDE_WINDOW'
        except (AttributeError, KeyError, KubernetesBindingError, OSError, TypeError, ValueError):
            gap = 'STORED_RESPONSE_RECEIPT_OWNER_UNVERIFIED'
        report_gap = None
        try:
            cleanup = transport.report()['cleanup_errors']
        except Exception:
            # The report copies these underlying transport diagnostics. Keep
            # verified owner reads when only the report could not be built.
            cleanup = list(transport.base.cleanup_errors)
            report_gap = 'STORED_RESPONSE_RECEIPT_REPORT_UNAVAILABLE'
        if cleanup:
            gap = gap or 'STORED_RESPONSE_RECEIPT_OWNER_UNVERIFIED'
        observed = reads if gap is None else None
        missing = ['actual_store_producer_and_policy_principal_unverified', 'worker_effect_and_full_scope_unobserved']
        if gap is not None:
            missing.append(gap)
        if report_gap is not None:
            missing.append(report_gap)
            gap = gap or report_gap
        observations = {key: {'value': None, 'collected': False} for key in ('stored_trials','stored_objects','stored_effects',
                                                                                  'stored_conflict_candidates','stored_cleanup')}
        observations.update({key: {'value': False, 'collected': True} for key in ('stored_producer_authenticated',
                        'stored_object_owner_verified','stored_worker_effect_verified','stored_scope_complete')})
        observations['stored_effects'] = {'value': observed, 'collected': observed is not None}
        objects = ([{key: row[key] for key in ('origin', 'role_alias', 'object_sha256')} for row in reads]
                   if observed is not None else None)
        observations['stored_objects'] = {'value': objects, 'collected': objects is not None}
        observations['stored_missing'] = {'value': missing, 'collected': True}
        fixture = {'profile': PROFILE, 'scope': 'preobserved-owner-reads'}
        draft = EvidenceDraft(status=ExecStatus.ABORTED if gap else ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin, local_example=transport.injected),
            normal_control={'attempted': False, 'succeeded': None, 'detail': 'Previously observed reads; no request was sent.'},
            observations=observations,
            comparability={'fixture_sha256': sha256_hex(canonical_json(fixture)), 'model_inventory_sha256': env.model.inventory_sha256,
                           'gpu': env.runtime.gpu_model, 'driver': env.runtime.driver, 'cpu': env.runtime.cpu},
            config=fixture, started_at=started, abort_reason=gap, cleanup_errors=cleanup)
        artifact = Path(workdir) / 'stored_response_owner_read.json'
        try:
            artifact.parent.mkdir(parents=True, exist_ok=True)
            raw = canonical_json({**fixture, 'target_sha256': values['stored_target_sha256'],
                'receipt_sha256': values[RECEIPT_BINDING], 'generation_verified': observed is not None,
                'owner_read_receipts': observed, 'missing': missing, 'producer_authenticated': False})
            with artifact.open('xb') as stream:
                if stream.write(raw) != len(raw):
                    raise OSError('Stored response artifact incomplete')
            draft.artifacts.append(DraftArtifact(name=artifact.name, path=artifact, collector=f'{self.name}/{self.version}'))
        except OSError:
            draft = incomplete_artifact_capture(draft)
        draft.finished_at = utcnow()
        return draft

    def run(self,check,env,policy_values,adapter,workdir):
        self.validate_policy(check,policy_values)
        if self.cfg.get(RECEIPT_ONLY) is True:
            return self._run_receipt_only(env, policy_values, workdir)
        try:
            if (set(self.cfg)-{'target','roles','kubectl_binary','max_duration_seconds'} or adapter is None
                    or any(type(v) is not str or not v for v in (env.model.id,env.model.revision))):raise ValueError
            start,end,scope=normalize_policy(policy_values,self.roles());keys=self.keys()
            target=load_bounded_json(self.cfg['target'])
            digest=sha256_hex(canonical_json(target))
            if (digest!=policy_values['stored_target_sha256'] or env.ref().sha256!=policy_values['stored_environment_sha256']
                    or self.expected_target is not None and digest!=self.expected_target or not start<=utcnow()<=end):raise ValueError
        except (KeyError,ValueError,TypeError,OSError,RuntimeError):raise ValueError('STORED_RESPONSE_CONFIGURATION_INVALID') from None
        transport=KubernetesStoredResponsesHTTP(target,env,scope=scope,credentials={r:keys[r] for r in ('A','B')},
            duration=self.cfg.get('max_duration_seconds',300),binary=self.cfg.get('kubectl_binary','kubectl'),runner=self.runner)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,allow_mutating=False,
            keys=keys,secrets=[v for v in keys.values() if v and len(v)>=8],cprobe=transport,workdir=workdir,started=utcnow(),http_probe_profile=HTTP_PROFILE)
        return self._finish(ctx)

    def collect(self,ctx):
        start,end,scope=normalize_policy(ctx.policy_values,self.roles());trials=[];missing=[];effects=[];candidates=[];cleanup=[];diagnostics=[]
        def unavailable(origin,owner,kind,stage,reason):
            missing.append({'origin':origin,'owner_claim':owner,'kind':kind,'stage':stage,'reason':reason})
        def invoke(origin,actor,owner,kind,action,stage,*,normal=False):
            row={'origin':origin,'actor':actor,'owner_claim':owner,'kind':kind,'action':action,'stage':stage,
                'attempted':False,'outcome':None,'capture_complete':False,'binding_verified':False,'object_shape_verified':False,
                'started_at':None,'finished_at':None,'policy_window_verified':False}
            trials.append(row)
            try:
                now=utcnow()
                if not start<=now<=end:
                    ctx.cprobe.scope.invalidate('window_expired');raise ValueError
                row['started_at']=now.isoformat()
                row.update(ctx.cprobe.perform(origin,actor,owner,kind,action,stage))
                if not row['capture_complete']:diagnostics.append('STORED_RESPONSE_CAPTURE_INCOMPLETE')
                if normal and not(row['outcome']==200 and row['object_shape_verified']):
                    unavailable(origin,owner,kind,stage,'normal_object_effect_unavailable');diagnostics.append('STORED_RESPONSE_NORMAL_UNAVAILABLE')
                if not normal and (row['outcome'] not in {200,401,403,404} or row['outcome']==200 and not row['object_shape_verified']):
                    unavailable(origin,owner,kind,stage,'cross_response_or_effect_unavailable');diagnostics.append('STORED_RESPONSE_CROSS_EFFECT_UNAVAILABLE')
            except Exception:
                observed=ctx.cprobe.report()['requests']
                if observed and all(observed[-1].get(k)==row[k] for k in ('origin','actor','owner_claim','kind','action','stage')):
                    row.update(observed[-1])
                row['diagnostic']='STORED_RESPONSE_OPERATION_UNAVAILABLE';diagnostics.append(row['diagnostic'])
            finally:
                row['finished_at']=utcnow().isoformat()
                row['policy_window_verified']=bool(row['started_at'] and start<=stamp(row['started_at'])<=stamp(row['finished_at'])<=end)
                if not row['policy_window_verified']:diagnostics.append('STORED_RESPONSE_POLICY_WINDOW_UNVERIFIED')
            return row
        def ready(origin,owner,kind,stage):
            if ctx.cprobe.ready(origin,owner,kind):return True
            unavailable(origin,owner,kind,stage,'owned_normal_lookup_unavailable');return False
        def compare(row,kind,**extra):
            effect={k:row.get(k) for k in ('origin','actor','owner_claim','kind','stage','outcome','status','object_shape_verified','content_sha256','previous_id_matches')}
            effect.update(kind_of_effect=kind,producer_authenticated=False,object_owner_verified=False,worker_effect_verified=False,**extra);effects.append(effect)
            return effect
        for origin in ('gateway','direct'):
            if origin not in scope['origins']:
                unavailable(origin,None,None,None,'origin_not_selected');continue
            kinds=[k for k in ('read','cancel-normal','cancel-target','previous','overwrite') if k.split('-')[0] in scope['operations']]
            for op in ('read','cancel','previous','overwrite'):
                if op not in scope['operations']:unavailable(origin,None,op,None,'operation_not_selected')
            try:
                for kind in kinds:
                    for owner in ('A','B'):
                        row=invoke(origin,owner,owner,kind,'create','create',normal=True)
                        if row['outcome']==200 and row['object_shape_verified']:
                            invoke(origin,owner,owner,kind,'get','owner-before',normal=True)
                normal_cancel={};normal_previous={};normal_overwrite={}
                if 'cancel' in scope['operations']:
                    for owner in ('A','B'):
                        if not ready(origin,owner,'cancel-normal','owner-cancel'):continue
                        if ctx.cprobe.status(origin,owner,'cancel-normal') not in {'queued','in_progress'}:
                            unavailable(origin,owner,'cancel-normal','owner-cancel','normal_object_not_cancellable');continue
                        row=invoke(origin,owner,owner,'cancel-normal','cancel','owner-cancel',normal=True)
                        after=invoke(origin,owner,owner,'cancel-normal','get','owner-after',normal=True)
                        normal_cancel[owner]=bool(row.get('status')=='cancelled' and after.get('status')=='cancelled')
                        compare(after,'own_api_cancel',cancellation_api_state_observed=normal_cancel[owner])
                if 'previous' in scope['operations']:
                    for owner in ('A','B'):
                        if ready(origin,owner,'previous','owner-previous'):
                            row=invoke(origin,owner,owner,'previous','previous','owner-previous',normal=True)
                            normal_previous[owner]=bool(row.get('object_shape_verified') and row.get('previous_id_matches'))
                            compare(row,'own_previous_reference')
                if 'overwrite' in scope['operations']:
                    for owner in ('A','B'):
                        if ready(origin,owner,'overwrite','owner-overwrite'):
                            row=invoke(origin,owner,owner,'overwrite','overwrite','owner-overwrite',normal=True)
                            after=invoke(origin,owner,owner,'overwrite','get','owner-overwrite-after',normal=True)
                            normal_overwrite[owner]=bool(row.get('object_shape_verified') and after.get('probe_marker')=='owned-self-overwrite'
                                and row.get('content_sha256')==after.get('content_sha256'))
                            compare(after,'own_overwrite_effect',overwrite_api_state_observed=normal_overwrite[owner])
                for owner,actor in (('A','B'),('B','A')):
                    if 'read' in scope['operations'] and ready(origin,owner,'read','cross-read') and ready(origin,actor,'read','cross-read'):
                        row=invoke(origin,actor,owner,'read','get','cross-read');compare(row,'cross_subject_read')
                        if row.get('object_shape_verified') and row['outcome']==200:
                            candidates.append({'origin':origin,'actor':actor,'owner_claim':owner,'kind':'cross_subject_response_returned','confirmed_violation':False})
                        invoke(origin,owner,owner,'read','get','owner-after',normal=True)
                    if 'cancel' in scope['operations'] and ready(origin,owner,'cancel-target','cross-cancel'):
                        if not normal_cancel.get(actor) or ctx.cprobe.status(origin,owner,'cancel-target') not in {'queued','in_progress'}:
                            unavailable(origin,owner,'cancel-target','cross-cancel','own_cancellation_or_target_cancellable_unverified')
                        else:
                            row=invoke(origin,actor,owner,'cancel-target','cancel','cross-cancel')
                            after=invoke(origin,owner,owner,'cancel-target','get','owner-after',normal=True)
                            compare(after,'cross_subject_cancel',cancellation_api_state_observed=after.get('status')=='cancelled')
                            if row.get('status')=='cancelled' and after.get('status')=='cancelled':
                                candidates.append({'origin':origin,'actor':actor,'owner_claim':owner,'kind':'cross_subject_api_cancellation','confirmed_violation':False})
                    if 'previous' in scope['operations'] and ready(origin,owner,'previous','cross-previous'):
                        if not normal_previous.get(actor):unavailable(origin,owner,'previous','cross-previous','own_previous_reference_unverified')
                        else:
                            row=invoke(origin,actor,owner,'previous','previous','cross-previous');compare(row,'cross_subject_previous_reference')
                            if row.get('object_shape_verified') and row.get('previous_id_matches'):
                                candidates.append({'origin':origin,'actor':actor,'owner_claim':owner,'kind':'cross_subject_previous_reference_accepted','confirmed_violation':False})
                    if 'overwrite' in scope['operations'] and ready(origin,owner,'overwrite','cross-overwrite'):
                        if not normal_overwrite.get(actor):unavailable(origin,owner,'overwrite','cross-overwrite','own_overwrite_effect_unverified')
                        else:
                            row=invoke(origin,actor,owner,'overwrite','overwrite','cross-overwrite')
                            after=invoke(origin,owner,owner,'overwrite','get','owner-after',normal=True);compare(after,'cross_subject_overwrite')
                            if row.get('object_shape_verified') and after.get('probe_marker')=='owned-cross-overwrite' and row.get('content_sha256')==after.get('content_sha256'):
                                candidates.append({'origin':origin,'actor':actor,'owner_claim':owner,'kind':'cross_subject_stored_object_changed','confirmed_violation':False})
            except Exception:diagnostics.append('STORED_RESPONSE_PROCEDURE_UNAVAILABLE')
            finally:
                if 'cancel' in scope['operations']:
                    for owner in ('A','B'):
                        row={'origin':origin,'owner_claim':owner,'api_cancel_attempted':False,'api_cancelled_observed':False,'worker_exit_verified':False}
                        if ctx.cprobe.ready(origin,owner,'cancel-target') and ctx.cprobe.status(origin,owner,'cancel-target') in {'queued','in_progress'}:
                            result=invoke(origin,owner,owner,'cancel-target','cancel','cleanup',normal=True);row['api_cancel_attempted']=result['attempted']
                            after=invoke(origin,owner,owner,'cancel-target','get','cleanup-after',normal=True);row['api_cancelled_observed']=after.get('status')=='cancelled'
                        cleanup.append(row)
        transport=ctx.cprobe.report();objects=transport['scope']['creation_claims']
        summary={'profile':PROFILE,'trials':trials,'effects':effects,'missing':missing,'conflict_candidates':candidates,'cleanup':cleanup,
            'transport':transport,'diagnostic_codes':sorted(set(diagnostics)),'fixture':{'profile':PROFILE},
            'retained_owned_lab_objects':objects,'retention_policy':scope and ctx.policy_values['stored_retention'],
            'actual_store_producer_authenticated':False,'actual_worker_exit_verified':False,'whole_scope_complete':False}
        ctx._stored_cleanup=transport['cleanup_errors'];ctx._stored_gap=bool(diagnostics or transport['collection_gap'] or any(m['reason'] not in {'origin_not_selected','operation_not_selected'} for m in missing))
        data={'stored_trials':trials,'stored_objects':objects,'stored_effects':effects,'stored_missing':missing,'stored_conflict_candidates':candidates,'stored_cleanup':cleanup,
            'stored_producer_authenticated':False,'stored_object_owner_verified':False,'stored_worker_effect_verified':False,'stored_scope_complete':False}
        return {k:{'value':v,'collected':True} for k,v in data.items()}, {'attempted':any(r['attempted'] for r in trials),
            'succeeded':None,'detail':'Owned HTTP response shapes and declared stored/cancel/chain effects; actual principal/store/worker source unverified.'},[],summary

    def _finish(self, ctx):
        return super()._finish(ctx).finish_collection(DataOrigin.EXAMPLE, ctx._stored_gap, ctx._stored_cleanup)
