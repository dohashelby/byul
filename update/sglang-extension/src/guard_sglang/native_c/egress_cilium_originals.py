"""Saved stock Cilium endpoint originals via unchanged upstream decoders.

No CLI/API call, source publisher or flow event is created here. Reported
policy state is neither observed traffic nor independent source authority.
"""
from pathlib import Path
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope

FIELDS={'namespace','daemonset','agent_pod','endpoint','policy_status'}


class _SavedReadback:
    """Adapt supplied originals to existing decoder ABI; never an I/O runner."""
    def __init__(self, originals, engine, agent_pod, helper):
        self.binding={'engine':engine};self.helper=helper;self.agent_pod=agent_pod
        if type(originals) is not dict or set(originals)!=FIELDS:
            raise ValueError('C_EGRESS_SAVED_CILIUM_ORIGINAL_SET_REQUIRED')
        self.values={};self.hashes={}
        for name,raw in originals.items():
            limit=1024 if name=='policy_status' else 262144
            if type(raw) is not bytes or not 0<len(raw)<=limit:
                raise ValueError('C_EGRESS_SAVED_CILIUM_ORIGINAL_BOUND')
            value=strict_json(raw,limit=limit)
            if type(value) is not dict:raise ValueError('C_EGRESS_SAVED_CILIUM_NATIVE_OBJECT_REQUIRED')
            self.values[name]=value;self.hashes[name]=sha256_hex(raw)
        self.endpoint=helper._endpoint_binding(self.values['endpoint'],engine)
        self.projection_consumed=False

    def _call(self,args,**bounds):
        ordinary={('get','namespace','kube-system','-o','json'):'namespace',
            ('--namespace=kube-system','get','daemonset','cilium','-o','json'):'daemonset',
            ('--namespace=kube-system','get','pod',self.agent_pod,'-o','json'):'agent_pod'}
        key=tuple(args)
        if key in ordinary:return self.values[ordinary[key]]
        status=('--namespace=kube-system','exec',self.agent_pod,'--container=cilium-agent','--',
            'cilium-dbg','--host=unix:///var/run/cilium/cilium.sock','endpoint','get',str(self.endpoint['id']),
            '--output',self.helper._ENDPOINT_OUTPUT)
        if key!=status:raise ValueError('C_EGRESS_SAVED_CILIUM_DECODER_ABI_CHANGED')
        self.projection_consumed=True
        return self.values['policy_status']


def review_cilium_endpoint_originals(*,env,engine,agent_pod,before,after,scope_sha256):
    """Decode selected native originals; input scope itself remains a claim."""
    _scope(env)
    if (type(engine) is not dict or type(agent_pod) is not str
            or re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}',agent_pod) is None
            or type(scope_sha256) is not str or re.fullmatch('[0-9a-f]{64}',scope_sha256) is None):
        raise ValueError('C_EGRESS_SAVED_CILIUM_SELECTION_REQUIRED')
    from guard.executors import kubernetes_passive_egress_policy as helper
    states=[];bindings=[];hashes=[]
    try:
        for originals in (before,after):
            saved=_SavedReadback(originals,engine,agent_pod,helper)
            agent=helper._agent_readback(saved,agent_pod)
            state=helper._reported_state(saved,agent,saved.endpoint)
            if not saved.projection_consumed:raise ValueError()
            states.append(state);bindings.append(saved.endpoint);hashes.append(saved.hashes)
    except (KeyError,TypeError,ValueError):
        raise ValueError('C_EGRESS_SAVED_CILIUM_ORIGINALS_INVALID') from None
    if states[0]!=states[1] or bindings[0]!=bindings[1]:
        raise ValueError('C_EGRESS_SAVED_CILIUM_STATE_CHANGED')
    return {'schema':'guard-sglang-cilium-endpoint-original-review/1','scope_sha256':scope_sha256,
        'version':env.engine.version,'environment_ref':env.ref().model_dump(mode='json'),
        'selected_engine_sha256':sha256_hex(canonical_json(engine)),
        'originals_sha256':{'before':hashes[0],'after':hashes[1]},
        'decoder_source_sha256':sha256_hex(Path(helper.__file__).read_bytes()),
        'reported_state':states[0],'native_endpoint_and_agent_binding_consistent':True,
        'reported_revision_stable_across_supplied_originals':True,
        'actual_original_producer_authenticated':False,'originals_clock_or_attempt_attribution_verified':False,
        'flow_or_DNS_received':False,'PID_endpoint_join_verified':False,
        'actual_policy_enforcement_verified':False,'whole_check_verified':False}


def recipe_files():
    from . import trial_scope
    from guard.executors import kubernetes_passive_egress_policy as helper
    from guard.runtime import kubernetes_binding
    return {Path(__file__),Path(trial_scope.__file__),Path(helper.__file__),Path(kubernetes_binding.__file__)}
