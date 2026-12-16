"""REQ06 same public CLI, isolated owned Responses and declared HTTP effects.

On a stock (`lab: false`) target (2026-12-04 user decision) the transport is opened only
under the state-changing stock overlay admission (`sensor_overlay_target.admit`, no sensor
part): Pod qualified and every routed namespace owned, before any Response is created.
The same Pod is qualified again after the operations; evidence there is DECLARED at most.
"""
from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin,canonical_json,sha256_hex,utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError
from . import sensor_overlay_target
from guard.runtime.kubernetes_stored_responses import KubernetesStoredResponsesHTTP,HTTP_PROFILE
from .http_common import Ctx,HttpCheckExecutor
from .stored_response_contract import PROFILE,normalize_policy,reviewed_sources,stamp


CROSS_STAGES=('cross-read','cross-cancel','cross-previous','cross-overwrite')
COLLECTION_INCOMPLETE='STORED_RESPONSE_COLLECTION_INCOMPLETE'


def _sent(row):
    # Sent and answered by the probe: an outcome (HTTP status or a probe-observed
    # failure such as `timeout`) exists. A dispatch killed before any row stays unsent.
    return bool(row.get('attempted') and row.get('outcome') is not None)


def stored_challenges(steps,trials):
    """REQ-06 challenge records in the pack's own step wording; attempted only when sent.

    1. "A·B object creation": a create of both A and B was sent and answered.
    2. Cross-subject attempts: at least one cross read, cancel, previous or overwrite was
       sent and answered (each stage is listed).
    3. Stored object and actual work effect: never attempted. The step needs the actual work
       effect, which no request here reads (`stored_worker_effect_verified` is fixed False); an
       owner-after API read that followed a sent cross operation is kept as an observation only,
       so half of the step is never recorded as the whole step.
    """
    steps=tuple(steps or ())
    if len(steps)!=3:return []
    created={r.get('actor') for r in trials if r.get('action')=='create' and r.get('stage')=='create' and _sent(r)}
    cross=sorted({r['stage'] for r in trials if r.get('stage') in CROSS_STAGES and _sent(r)})
    after=False;targets=set()
    for r in trials:
        key=(r.get('origin'),r.get('owner_claim'),r.get('kind'))
        if r.get('stage') in CROSS_STAGES and _sent(r):targets.add(key)
        elif r.get('stage')=='owner-after' and key in targets and _sent(r):after=True
    return [
        {'step':steps[0],'attempted':created=={'A','B'},'observations':{'created_actors':sorted(a for a in created if type(a) is str)}},
        {'step':steps[1],'attempted':bool(cross),'observations':{'cross_stages':cross}},
        {'step':steps[2],'attempted':False,'observations':{'owner_after_read':after,'worker_effect_verified':False}},
    ]


def abort_codes(diagnostics,transport,missing):
    """Sorted cause codes of an incomplete REQ-06 collection (never empty)."""
    codes=set(diagnostics)
    codes.update(r['diagnostic'] for r in transport.get('requests') or [] if type(r.get('diagnostic')) is str)
    if transport.get('cleanup_errors'):codes.add('STORED_RESPONSE_CLEANUP_UNVERIFIED')
    if any(m['reason'] not in {'origin_not_selected','operation_not_selected'} for m in missing):codes.add('STORED_RESPONSE_SCOPE_INCOMPLETE')
    return sorted(codes) or [COLLECTION_INCOMPLETE]


class KubernetesStoredResponsesExecutor(HttpCheckExecutor):
    name='stored_responses';version='0.1.0';requires_roles=True;requires_route_scope=False;functional_via='gateway'

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target=expected_target_sha256

    def validate_policy(self,check,values):
        if check.id!='REQ-06' or getattr(check,'collection_profile',None)!=PROFILE:raise ValueError('STORED_RESPONSE_PROFILE_UNSUPPORTED')
        normalize_policy(values,self.roles())

    def run(self,check,env,policy_values,adapter,workdir):
        self.validate_policy(check,policy_values)
        try:
            if (set(self.cfg)-{'target','roles','kubectl_binary','max_duration_seconds'} or adapter is None
                    or any(type(v) is not str or not v for v in (env.model.id,env.model.revision))):raise ValueError
            start,end,scope=normalize_policy(policy_values,self.roles(),sources=reviewed_sources(env));keys=self.keys()
            target=load_bounded_json(self.cfg['target'])
            digest=sha256_hex(canonical_json(target))
            if (digest!=policy_values['stored_target_sha256'] or env.ref().sha256!=policy_values['stored_environment_sha256']
                    or self.expected_target is not None and digest!=self.expected_target or not start<=utcnow()<=end):raise ValueError
        except (KeyError,ValueError,TypeError,OSError,RuntimeError):raise ValueError('STORED_RESPONSE_CONFIGURATION_INVALID') from None
        self._stock_summary={'diagnostic_codes':[]}
        stock=target.get('lab') is False
        # A release whose stock campaign attaches no guard overlay (provider data, 2026-12-13: SGLang)
        # admits its overlay-free stock target; every other release keeps the declared-overlay rule.
        # Only an overlay-free release passes the extra flag; every other call keeps the original shape.
        self._overlay_kwargs=({"overlay_free":True} if stock and sensor_overlay_target.overlay_free_release(
            env.engine.name,env.engine.version,self.name) else {})
        # Owned Responses are a state change: the routed namespaces must be owned (2026-11-02 kept).
        admission=((lambda routes:sensor_overlay_target.admit(target,routes.base,self._stock_summary,parts=frozenset(),
            state_change=True,binding=routes.binding,**self._overlay_kwargs)) if stock else None)
        try:
            transport=KubernetesStoredResponsesHTTP(target,env,scope=scope,credentials={r:keys[r] for r in ('A','B')},
                duration=self.cfg.get('max_duration_seconds',300),binary=self.cfg.get('kubectl_binary','kubectl'),runner=self.runner,
                stock_admission=admission)
        except KubernetesBindingError:
            detail=self._stock_summary.get('stock_overlay_admission')
            if stock and detail is not None and not detail.get('admitted'):
                raise ValueError('; '.join([sensor_overlay_target.UNQUALIFIED,*detail['diagnostic_codes']])) from None
            raise
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,allow_mutating=False,
            keys=keys,secrets=[v for v in keys.values() if v and len(v)>=8],cprobe=transport,workdir=workdir,started=utcnow(),http_probe_profile=HTTP_PROFILE)
        return self._finish(ctx)

    def collect(self,ctx):
        start,end,scope=normalize_policy(ctx.policy_values,self.roles(),sources=reviewed_sources(ctx.env));trials=[];missing=[];effects=[];candidates=[];cleanup=[];diagnostics=[]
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
            # A cancel object is created right before its own cancel and cleaned up right after it
            # (16th run REQ-06): created with the other kinds, it had finished long before the
            # owner and cross cancels reached it, so both were skipped as not cancellable.
            def create(owner,kind):
                row=invoke(origin,owner,owner,kind,'create','create',normal=True)
                if row['outcome']==200 and row['object_shape_verified']:
                    invoke(origin,owner,owner,kind,'get','owner-before',normal=True)
            cleaned=set()
            def cleanup_target(owner):
                cleaned.add(owner)
                row={'origin':origin,'owner_claim':owner,'api_cancel_attempted':False,'api_cancelled_observed':False,'worker_exit_verified':False}
                if ctx.cprobe.ready(origin,owner,'cancel-target') and ctx.cprobe.status(origin,owner,'cancel-target') in {'queued','in_progress'}:
                    result=invoke(origin,owner,owner,'cancel-target','cancel','cleanup',normal=True);row['api_cancel_attempted']=result['attempted']
                    after=invoke(origin,owner,owner,'cancel-target','get','cleanup-after',normal=True);row['api_cancelled_observed']=after.get('status')=='cancelled'
                cleanup.append(row)
            try:
                for kind in kinds:
                    if kind.startswith('cancel-'):continue
                    for owner in ('A','B'):create(owner,kind)
                normal_cancel={};normal_previous={};normal_overwrite={}
                if 'cancel' in scope['operations']:
                    for owner in ('A','B'):
                        create(owner,'cancel-normal')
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
                    if 'cancel' in scope['operations']:
                        create(owner,'cancel-target')
                        if ready(origin,owner,'cancel-target','cross-cancel'):
                            if not normal_cancel.get(actor) or ctx.cprobe.status(origin,owner,'cancel-target') not in {'queued','in_progress'}:
                                unavailable(origin,owner,'cancel-target','cross-cancel','own_cancellation_or_target_cancellable_unverified')
                            else:
                                row=invoke(origin,actor,owner,'cancel-target','cancel','cross-cancel')
                                after=invoke(origin,owner,owner,'cancel-target','get','owner-after',normal=True)
                                compare(after,'cross_subject_cancel',cancellation_api_state_observed=after.get('status')=='cancelled')
                                if row.get('status')=='cancelled' and after.get('status')=='cancelled':
                                    candidates.append({'origin':origin,'actor':actor,'owner_claim':owner,'kind':'cross_subject_api_cancellation','confirmed_violation':False})
                        cleanup_target(owner)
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
                # Safety net: an owner whose cancel object was not cleaned up in order (an
                # exception, or a skipped pair) is cleaned up here.
                if 'cancel' in scope['operations']:
                    for owner in ('A','B'):
                        if owner not in cleaned:cleanup_target(owner)
        stock=getattr(ctx.cprobe,'stock_admission',None);stock_summary=None
        if stock is not None:
            # The same Pod still qualifies after the operations (TOCTOU bound); a gap only.
            stock_summary={'stock_overlay_admission':dict(self._stock_summary.get('stock_overlay_admission') or {}),'diagnostic_codes':diagnostics}
            sensor_overlay_target.recheck_admission(stock,ctx.target,ctx.cprobe.base,stock_summary,binding=ctx.cprobe.binding,
                **getattr(self,"_overlay_kwargs",{}))
        transport=ctx.cprobe.report();objects=transport['scope']['creation_claims']
        summary={'profile':PROFILE,'trials':trials,'effects':effects,'missing':missing,'conflict_candidates':candidates,'cleanup':cleanup,
            'transport':transport,'diagnostic_codes':sorted(set(diagnostics)),'fixture':{'profile':PROFILE},
            'retained_owned_lab_objects':objects,'retention_policy':scope and ctx.policy_values['stored_retention'],
            'actual_store_producer_authenticated':False,'actual_worker_exit_verified':False,'whole_scope_complete':False}
        if stock_summary is not None:
            summary['stock_overlay_admission']=stock_summary['stock_overlay_admission'];summary['target_class']=sensor_overlay_target.TARGET_CLASS
        ctx._stored_cleanup=transport['cleanup_errors'];ctx._stored_gap=bool(diagnostics or transport['collection_gap'] or any(m['reason'] not in {'origin_not_selected','operation_not_selected'} for m in missing))
        ctx._stored_abort=abort_codes(diagnostics,transport,missing) if ctx._stored_gap else []
        challenges=stored_challenges(getattr(getattr(ctx,'check',None),'challenge_steps',()),trials)
        data={'stored_trials':trials,'stored_objects':objects,'stored_effects':effects,'stored_missing':missing,'stored_conflict_candidates':candidates,'stored_cleanup':cleanup,
            'stored_producer_authenticated':False,'stored_object_owner_verified':False,'stored_worker_effect_verified':False,'stored_scope_complete':False}
        return {k:{'value':v,'collected':True} for k,v in data.items()}, {'attempted':any(r['attempted'] for r in trials),
            'succeeded':None,'detail':'Owned HTTP response shapes and declared stored/cancel/chain effects; actual principal/store/worker source unverified.'},challenges,summary

    def _finish(self, ctx):
        # A stock target under its admitted overlay is DECLARED at most (2026-12-03 D2); a lab target,
        # an injected runner or an EXAMPLE environment stays EXAMPLE as before.
        ceiling=(DataOrigin.EXAMPLE if self.runner is not None or getattr(ctx.cprobe,'injected',False)
                 or ctx.env.data_origin==DataOrigin.EXAMPLE or ctx.target.get('lab') is not False else DataOrigin.DECLARED)
        draft=super()._finish(ctx).finish_collection(ceiling, ctx._stored_gap, ctx._stored_cleanup)
        if ctx._stored_gap:
            # Name the incomplete collection's causes (the 14th run left it null).
            known=(draft.abort_reason or '').split('; ') if draft.abort_reason else []
            draft.abort_reason='; '.join([*known,*(c for c in ctx._stored_abort if c not in known)])
        return draft
