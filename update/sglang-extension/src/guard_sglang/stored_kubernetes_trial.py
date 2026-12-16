"""Bind the selected owner-only fixture to its current SGLang engine generation."""

import base64
from pathlib import Path

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE

from .field_preparation import prepared_scope
from .stored_http_wire import AUTH, LIMIT, OBJECT, PATH
from .stored_trial import run_owned_normal_trial


class StoredKubernetesTransport:
    def __init__(self, target, env, *, authorization, approval, owner_principal_sha256,
                 identity_policy_sha256, runner=None):
        if type(authorization) is not str or not AUTH.fullmatch(authorization):
            raise ValueError('SGLANG_STORED_APPROVED_CREDENTIAL_REQUIRED')
        self._route = KubernetesHTTP(target,env,duration=120,profile=REQUEST_BINDING_PROFILE,runner=runner)
        expected={'target_sha256':self._route.target_sha256,'owner_principal_sha256':owner_principal_sha256,
                  'identity_policy_sha256':identity_policy_sha256,'authorization_sha256':sha256_hex(authorization.encode('ascii'))}
        if target.get('lab') is not False or approval!=expected:
            raise ValueError('SGLANG_STORED_TRANSPORT_APPROVAL_CHANGED')
        self._credential=authorization
        self._owner=owner_principal_sha256
        self._identity_policy=identity_policy_sha256
        self._source=Path(__file__).with_name('stored_http_wire.py').read_text(encoding='utf-8')
        self._id=None
        self._created=False
        self._attempted=set()
        self._read_completed=False

    def _verify(self):
        live=self._route._verify(capture_snapshot=True)['engine']
        chosen,=[c for c in live['spec']['containers'] if c['name']==self._route.binding['engine']['container']]
        values=[a for a in chosen.get('args',()) if a.split('=',1)[0]=='--enable-response-store']
        if values!=['--enable-response-store']:
            raise ValueError('SGLANG_STORED_CURRENT_STORE_LAUNCH_UNVERIFIED')

    def __call__(self, request):
        method,path,body=request['method'],request['path'],request.get('body')
        if request['owner_principal_sha256']!=self._owner or method in self._attempted:
            raise ValueError('SGLANG_STORED_TRANSPORT_TRIAL_CHANGED')
        if method=='POST' and path==PATH and type(body) is dict and body.get('store') is True and body.get('stream') is False:
            candidate=body.get('request_id')
            if (self._id is not None or type(candidate) is not str or not OBJECT.fullmatch(candidate)
                    or body.get('model')!=self._route.api_model):
                raise ValueError('SGLANG_STORED_TRANSPORT_CREATE_CHANGED')
            self._id=candidate
        elif method!='GET' or body is not None or not self._created or path!=PATH+'/'+self._id:
            raise ValueError('SGLANG_STORED_TRANSPORT_PATH_CHANGED')
        self._attempted.add(method)
        raw,result=self._exchange(method,path,body,self._credential)
        if method=='POST':
            self._created=result==200
        else:
            self._read_completed=result==200
        return raw,result

    def read_other(self, *, authorization, approval, principal_sha256):
        """One ordinary read of the exact synthetic object by an approved second subject."""
        if (not self._read_completed or "OTHER" in self._attempted
                or type(authorization) is not str or not AUTH.fullmatch(authorization)
                or authorization==self._credential or principal_sha256==self._owner
                or type(principal_sha256) is not str or len(principal_sha256)!=64
                or any(c not in '0123456789abcdef' for c in principal_sha256)
                or approval!={'target_sha256':self._route.target_sha256,
                              'other_principal_sha256':principal_sha256,
                              'identity_policy_sha256':self._identity_policy,
                              'authorization_sha256':sha256_hex(authorization.encode('ascii'))}):
            raise ValueError("SGLANG_STORED_OTHER_SUBJECT_UNVERIFIED")
        self._attempted.add("OTHER")
        return self._exchange("GET", PATH+"/"+self._id, None, authorization)

    def _exchange(self, method, path, body, authorization):
        self._verify()
        probe=self._route.binding['probe']
        endpoint=self._route.endpoint
        remaining=min(20.0,self._route.deadline-self._route.clock())
        if remaining<=0:
            raise ValueError('SGLANG_STORED_TRANSPORT_DEADLINE')
        payload=canonical_json({'host':endpoint.hostname,'port':endpoint.port,'authorization':authorization,
                                'method':method,'path':path,'body':body})
        try:
            result=self._route._call(['--namespace='+probe['namespace'],'exec','-i',probe['pod'],
                '--container='+probe['container'],'--','python3','-I','-S','-c',self._source,str(remaining)],
                payload=payload,cap=2*LIMIT,budget=remaining)
        finally:
            self._verify()
        if type(result) is not dict or set(result)!={'status','body'} or type(result['status']) is not int or not 100<=result['status']<=599:
            raise ValueError('SGLANG_STORED_TRANSPORT_RESPONSE_INVALID')
        raw=base64.b64decode(result['body'],validate=True)
        if len(raw)>LIMIT:
            raise ValueError('SGLANG_STORED_TRANSPORT_RESPONSE_BOUND')
        return raw,result['status']


def run_owned_kubernetes_trial(store, plan_ref, side, *, journal_root, authorization, credential_approval, runner=None, **inputs):
    """Use the existing persistent reservation, probe, and original-body verifier."""
    _,_,env=prepared_scope(store,plan_ref,side,('REQ-06',))
    sender=StoredKubernetesTransport(inputs['target'],env,authorization=authorization,approval=credential_approval,
        owner_principal_sha256=inputs['owner_principal_sha256'],identity_policy_sha256=inputs['identity_policy_sha256'],runner=runner)
    return run_owned_normal_trial(store,plan_ref,side,journal_root=journal_root,send=sender,**inputs)
