"""Closed startup admission samples; Ready=false engine only in this explicit profile.

A stock (`lab: false`) target is accepted only with a stock overlay admission
(`executors.sensor_overlay_target.admit`, 2026-12-04 user decision): the caller passes a
callable that admits the bound engine Pod, and its document is checked against the bound
Pod UID before any request. That path reads the engine through the generic owned Pod
gate (`KubernetesHTTP._verify`, Ready required); the A-owned startup binding that accepts
a Running/Unready engine stays lab-only.
"""

from guard.adapters.engine_profiles import supports
from copy import deepcopy
import re,threading
from guard.models import canonical_json,sha256_hex
from .response_evidence import complete_body, lifecycle_http_report
from .bounded import strict_json
from .engine_http import KubernetesHTTP,KubernetesBindingError,REQUEST_BINDING_PROFILE
from .engine_startup_binding import read_startup_binding

PROFILE='kubernetes-owned-mp-initialization-http-v1'
SLOTS=('before','after')


def _ready_projection(engine,container):
    """The startup readiness projection of one owned engine Pod (same shape as the startup binding)."""
    states=[row for row in engine['status']['containerStatuses'] if row.get('name')==container]
    conditions=[row.get('status') for row in engine['status'].get('conditions',[]) if row.get('type')=='Ready']
    if len(states)==len(conditions)==1 and conditions[0] in {'True','False','Unknown'} and type(states[0].get('ready')) is bool:
        return {'pod_ready':True if conditions[0]=='True' else False if conditions[0]=='False' else None,
                'container_ready':states[0]['ready']}
    return None


class KubernetesInitializationHTTP:
    profile=PROFILE
    def __init__(self,target,env,*,runner=None,duration=120,binary='kubectl',stock_admission=None):
        if not supports(env.engine.name, env.engine.version):raise KubernetesBindingError()
        if target.get('lab') is not True and (target.get('lab') is not False or not callable(stock_admission)):raise KubernetesBindingError()
        self.base=KubernetesHTTP(target,env,runner=runner,duration=duration,binary=binary,profile=REQUEST_BINDING_PROFILE)
        self.stock_admission=None
        if target.get('lab') is False:
            from guard.executors.sensor_overlay_target import valid_admission
            document=stock_admission(self.base)
            if not valid_admission(document,self.base.binding['engine']['pod_uid'],state_change=False):raise KubernetesBindingError()
            self.stock_admission=deepcopy(document)
        self.binding=deepcopy(self.base.binding);self.api_model=self.base.api_model;self.model_mapping=deepcopy(self.base.model_mapping)
        self.target_sha256=sha256_hex(canonical_json(target));self.engine_url=target['engine']['trusted_url']
        self.rows=[];self.failed=False;self._lock=threading.Lock();self._token=None;self._last=-1

    def __call__(self,*args,**kwargs):raise KubernetesBindingError()

    def perform(self,slot,request_id):
        selected=None
        with self._lock:
            try:
                if self.failed or type(slot) is not str or slot not in SLOTS or type(request_id) is not str:raise ValueError
                selected=SLOTS.index(slot)
                if selected<=self._last or self._last<0 and selected!=0:raise ValueError
                match=re.fullmatch('byul-lif09-([0-9a-f]{32})-'+slot,request_id)
                if match is None or self._token is not None and self._token!=match[1]:raise ValueError
                self._last=selected;self._token=match[1]
                request={'id':'lif09-'+slot,'method':'POST','mode':'json','url':self.engine_url+'/v1/completions',
                    'headers':{'X-Request-Id':request_id},'body':{'model':self.api_model,'prompt':'hello','max_tokens':1,'temperature':0,'stream':False}}
                before=self._verify_startup();budget=min(10,self.base.deadline-self.base.clock())
                if budget<=0:raise ValueError
                probe=self.binding['probe'];packet=self.base._call(['--namespace='+probe['namespace'],'exec','-i',probe['pod'],'--container='+probe['container'],
                    '--','python3','-c',self.base.source,str(budget)],payload=canonical_json({'requests':[request],'timeout':budget}),cap=2*1024**2,budget=budget)
                after=self._verify_startup()
                if type(packet) is not list or len(packet)!=1 or type(packet[0]) is not dict:raise ValueError
                value=packet[0]
                if (value.get('id'),value.get('method'),value.get('mode'))!=(request['id'],'POST','json'):raise ValueError
                status=value.get('outcome')
                if not(type(status) is int and 100<=status<=599 or type(status) is str and status in {'refused','timeout','unreachable','dns_error','error','probe_error'}):raise ValueError
                body_bytes = complete_body(value)
                complete = body_bytes is not None
                shape=False
                if complete and status==200:
                    body=strict_json(body_bytes,limit=131072)
                    choices=body.get('choices') if type(body) is dict else None
                    shape=(type(body) is dict and body.get('model')==self.api_model and type(choices) is list and 1<=len(choices)<=8
                        and all(type(c) is dict and type(c.get('text')) is str for c in choices))
                row={'case_id':'lif09-'+slot,'request_id_sha256':sha256_hex(request_id.encode()),'outcome':status,
                    'binding_verified':True,'capture_complete':complete,'normal_shape_verified':shape,
                    'declared_observation_kind':slot.removeprefix('observe-') if slot.startswith('observe-') else None,
                    'fault_activation_verified':False,'engine_readiness_before':before,'engine_readiness_after':after,'service_gate_verified':False,'all_preparation_stages_verified':False}
                self.rows.append(row);return deepcopy(row)
            except Exception:
                self.failed=True;self.rows.append({'case_id':'lif09-'+SLOTS[selected] if selected is not None else None,
                    'binding_verified':False,'diagnostic':'INITIALIZATION_HTTP_UNAVAILABLE'})
                raise KubernetesBindingError() from None

    def _verify_startup(self):
        if self.stock_admission is None:
            return read_startup_binding(self.base)['engine_readiness']
        # Stock target: the generic owned Pod gate (namespace UIDs, owned Pod identity, Ready).
        pods=self.base._verify()
        return _ready_projection(pods['engine'],self.binding['engine']['container'])

    def report(self):
        result=lifecycle_http_report(PROFILE, self)
        if self.stock_admission is not None:
            result.update(target_class='stock_sensor_overlay',
                stock_admission_sha256=sha256_hex(canonical_json(self.stock_admission)))
        return result
