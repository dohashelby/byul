"""Single-owner create/get fixture plans in a separate bounded testbed lifetime.

No HTTP transport, credential lookup, cross-owner operation or deployment. Exact
scope hashes constrain plans/captures; they do not authenticate an HTTP principal.
"""
from copy import deepcopy
import os
from pathlib import Path
import re
from uuid import uuid4

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_response_sensor import PREFIX as _NATIVE_RESPONSE_PREFIX
from guard.executors.stored_response_contract import stamp
from guard.models import canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from tools.sglang_reuse_c_deployment_inputs import _scope
from tools.sglang_reuse_c_testbed_inputs import review_stored_owner_pair

_FIELDS = {'variant_id','environment_sha256','session','target_sha256','owner_principal_sha256',
           'owner_role','identity_policy_sha256','decision_sha256','declaration_capture_sha256',
           'api_model_sha256','validity_start','validity_end','origin'}


class OwnedNormalResponseFixture:
    """Exactly one planned create then one GET of that returned synthetic object.

    native_observation selects the existing sensor's ID prefix for a new owned
    fixture; it does not qualify the producer or authenticate the declared owner.
    """

    def __init__(self, *, env, scope, api_model, native_observation=False):
        # Opt in only for the existing normal trial with its response observer.
        # The sensor's closed ID range and all authority checks remain unchanged.
        if type(native_observation) is not bool:
            raise ValueError('C_OWNER_FIXTURE_NATIVE_OPTION_INVALID')
        _scope(env)
        try:
            if (type(scope) is not dict or set(scope) != _FIELDS
                    or any(type(scope[k]) is not str or not re.fullmatch('[0-9a-f]{64}',scope[k])
                           for k in _FIELDS if k.endswith('_sha256'))
                    or scope['environment_sha256'] != env.ref().sha256
                    or type(scope['session']) is not str or not re.fullmatch('[0-9a-f]{32}',scope['session'])
                    or type(scope['variant_id']) is not str or not re.fullmatch('sglang-store-[a-z0-9-]{1,40}',scope['variant_id'])
                    or scope['owner_role'] != 'inference' or scope['origin'] != 'direct'
                    or type(api_model) is not str or not api_model
                    or scope['api_model_sha256'] != sha256_hex(api_model.encode())):
                raise ValueError
            start,end = stamp(scope['validity_start']),stamp(scope['validity_end'])
            if not 0 < (end-start).total_seconds() <= 600:
                raise ValueError
        except (ValueError,TypeError,KeyError):
            raise ValueError('C_OWNER_FIXTURE_SCOPE_INVALID') from None
        self._env,self._scope,self._model = env,deepcopy(scope),api_model
        self._start,self._end = start,end
        self._state,self._history = 'NEW',[]
        prefix = _NATIVE_RESPONSE_PREFIX if native_observation else 'resp_byul_owner_'
        self._object_id = prefix+scope['session']+'_'+uuid4().hex
        self._contract = get_provider(env.engine.name).evidence_contract('stored_response_http',env)
        self._create_raw = None
        self._get_raw = None
        self._completed_proof = None
        self._clock_diagnostic = None
        self._dispatch_plans = {}
        self._dispatch_started = set()
        self._dispatch_diagnostic = None
        self._check_time(stage='constructor')

    def _fail(self, code):
        diagnostic = deepcopy(self._clock_diagnostic)
        self._state = 'INVALIDATED'
        error = ValueError(code)
        # Preserve the existing exception type/message. Trusted operator code
        # can explicitly save this bounded metadata without a body or owner ID.
        error.fixture_diagnostic = diagnostic
        raise error

    def _check_time(self, *, stage):
        now = utcnow()
        last = stamp(self._history[-1]['at']) if self._history else None
        relation = 'BEFORE_START' if now < self._start else 'AFTER_END' if now > self._end else 'WITHIN_WINDOW'
        self._clock_diagnostic = {
            'schema':'guard-owned-response-fixture-clock-diagnostic/1',
            'stage':stage,'fixture_state':self._state,'scope_sha256':sha256_hex(canonical_json(self._scope)),
            'now_utc':now.isoformat(),'validity_start':self._start.isoformat(),'validity_end':self._end.isoformat(),
            'window_relation':relation,'seconds_from_start':(now-self._start).total_seconds(),
            'seconds_until_end':(self._end-now).total_seconds(),
            'last_recorded_event_at':last.isoformat() if last is not None else None,
            'observed_before_last_recorded_event':now < last if last is not None else None,
            'request_plan_issued':bool(self._history),
            'new_fixture_candidate_before_any_plan':self._state == 'NEW' and not self._history,
            'independent_clock_verified':False,'clock_reference_error_seconds':None,
            'wall_clock_direction_verified':False,'whole_scope_complete':False}
        if not self._start <= now <= self._end:
            self._fail('C_OWNER_FIXTURE_WINDOW_EXPIRED')
        if last is not None and now < last:
            self._fail('C_OWNER_FIXTURE_CLOCK_REVERSED')
        return now

    def _require(self, state, *, stage):
        now = self._check_time(stage=stage)
        if self._state != state:
            self._fail('C_OWNER_FIXTURE_ORDER_INVALID')
        return now

    def preflight_create(self):
        """Check an unused lifetime; issue no request and never renew its window.

        Main must also preserve/check its actual transport attempt journal before
        explicitly deciding on a fresh scope. A diagnostic is not retry approval.
        """
        self._require('NEW',stage='preflight_create')
        return {'schema':'guard-owned-response-fixture-preflight/1',
            'scope_sha256':sha256_hex(canonical_json(self._scope)),
            'ready_for_create_plan':True,'request_plan_issued':False,
            'clock':deepcopy(self._clock_diagnostic),'whole_scope_complete':False}

    def _capture_scope(self, session, target_sha256, owner_principal_sha256):
        if (session != self._scope['session'] or target_sha256 != self._scope['target_sha256']
                or owner_principal_sha256 != self._scope['owner_principal_sha256']):
            self._fail('C_OWNER_FIXTURE_CAPTURE_SCOPE_CHANGED')

    def create_request(self):
        now = self._require('NEW',stage='create_request')
        body = self._contract['creation_body'](self._model,self._object_id)
        # SGLang reserves two tokens when translating the Responses budget.
        body['max_output_tokens'] = 8
        self._state = 'CREATE_PLANNED'
        self._history.append({'phase':'create-planned','at':now.isoformat(),
                              'request_body_sha256':sha256_hex(canonical_json(body))})
        request = {'method':'POST','path':'/v1/responses','body':body,
                'scope_sha256':sha256_hex(canonical_json(self._scope)),
                'owner_principal_sha256':self._scope['owner_principal_sha256']}
        self._dispatch_plans['POST'] = deepcopy(request)
        return request

    def accept_create(self, raw, *, status, session, target_sha256, owner_principal_sha256):
        now = self._require('CREATE_PLANNED',stage='accept_create')
        self._capture_scope(session,target_sha256,owner_principal_sha256)
        try:
            if type(raw) is not bytes or type(status) is not int or status != 200:
                raise ValueError
            row = self._contract['response_projection'](strict_json(raw,limit=128*1024),
                expected_id=self._object_id,api_model=self._model)
            if not row['object_shape_verified'] or row['probe_marker'] != 'owned-original':
                raise ValueError
        except (ValueError,TypeError,KeyError):
            self._fail('C_OWNER_FIXTURE_CREATION_UNVERIFIED')
        self._create_raw = raw
        self._state = 'CREATED'
        self._history.append({'phase':'create-captured','at':now.isoformat(),'original_sha256':sha256_hex(raw)})

    def get_request(self):
        now = self._require('CREATED',stage='get_request')
        self._state = 'GET_PLANNED'
        self._history.append({'phase':'get-planned','at':now.isoformat()})
        request = {'method':'GET','path':'/v1/responses/'+self._object_id,
                'scope_sha256':sha256_hex(canonical_json(self._scope)),
                'owner_principal_sha256':self._scope['owner_principal_sha256']}
        self._dispatch_plans['GET'] = deepcopy(request)
        return request

    def dispatch_once(self, request, sender):
        """Recheck a bound plan immediately before one approved transport call.

        No HTTP client/credentials/retry is provided. Main supplies its existing
        same-owner transport and persistent attempt journal. A callback entry
        is not proof that HTTP started or that any worker/store effect occurred.
        An exception invalidates this lifetime and preserves its original type.
        """
        method = request.get('method') if type(request) is dict else None
        self._dispatch_diagnostic = {
            'schema':'guard-owned-response-dispatch-diagnostic/1',
            'scope_sha256':sha256_hex(canonical_json(self._scope)),
            'method':method if method in ('POST','GET') else None,
            'callback_entered':False,'outcome':'NOT_DISPATCHED','error_type':None,
            'prior_callback_methods':sorted(self._dispatch_started),
            'callback_may_have_started_in_lifetime':bool(self._dispatch_started),
            'request_plan_sha256':None,'clock':None,'retry_authorized':False,
            'HTTP_effect_verified':False,'principal_authenticated':False,'whole_scope_complete':False}
        diagnostic = self._dispatch_diagnostic
        try:
            if method not in ('POST','GET') or request != self._dispatch_plans.get(method):
                self._fail('C_OWNER_FIXTURE_DISPATCH_PLAN_CHANGED')
            self._require('CREATE_PLANNED' if method=='POST' else 'GET_PLANNED',
                          stage='dispatch_create' if method=='POST' else 'dispatch_get')
            diagnostic['clock'] = deepcopy(self._clock_diagnostic)
            diagnostic['request_plan_sha256'] = sha256_hex(canonical_json(self._dispatch_plans[method]))
            if method in self._dispatch_started:
                self._fail('C_OWNER_FIXTURE_DISPATCH_REPLAY')
            if not callable(sender):
                self._fail('C_OWNER_FIXTURE_SENDER_INVALID')
            # Mark before entering the transport, including uncertain outcomes.
            self._dispatch_started.add(method)
            diagnostic.update(callback_entered=True,callback_may_have_started_in_lifetime=True,
                              outcome='CALLBACK_ENTERED')
            raw,status = sender(deepcopy(self._dispatch_plans[method]))
            if type(raw) is not bytes or len(raw)>128*1024 or type(status) is not int or not 100<=status<=599:
                self._fail('C_OWNER_FIXTURE_TRANSPORT_RESULT_INVALID')
            diagnostic.update(outcome='RETURNED',response_sha256=sha256_hex(raw),response_bytes=len(raw),status=status)
            return raw,status
        except BaseException as error:
            self._state = 'INVALIDATED'
            diagnostic.update(outcome='ERROR',error_type=type(error).__name__,
                              clock=deepcopy(self._clock_diagnostic))
            # No exception text, raw object ID/body or transport command is saved.
            try:
                error.fixture_dispatch_diagnostic = deepcopy(diagnostic)
            except (AttributeError,TypeError):
                pass
            raise

    def dispatch_diagnostic(self):
        """Bounded copy for main's actual attempt journal; never retry approval."""
        return deepcopy(self._dispatch_diagnostic)

    def accept_get(self, raw, *, status, session, target_sha256, owner_principal_sha256):
        now = self._require('GET_PLANNED',stage='accept_get')
        self._capture_scope(session,target_sha256,owner_principal_sha256)
        try:
            pair = review_stored_owner_pair(env=self._env,create_body=self._create_raw,get_body=raw,
                object_id=self._object_id,api_model=self._model,
                owner_principal_sha256=self._scope['owner_principal_sha256'],
                identity_policy_sha256=self._scope['identity_policy_sha256'],create_status=200,get_status=status)
        except (ValueError,TypeError,KeyError):
            self._fail('C_OWNER_FIXTURE_OWN_GET_UNVERIFIED')
        self._state = 'DONE'
        self._get_raw = raw
        self._history.append({'phase':'get-captured','at':now.isoformat(),'original_sha256':sha256_hex(raw)})
        proof = {'schema':'guard-sglang-owned-response-fixture-lifetime/1','pair':pair,
            'declared_scope':deepcopy(self._scope),'scope_sha256':sha256_hex(canonical_json(self._scope)),
            'history':deepcopy(self._history),'fixture_state':self._state,
            'creation_then_own_get_shape_correlated':True,'effective_principal_verified':False,
            'actual_target_generation_verified':False,'installed_declaration_verified':False,
            'object_authorization_verified':False,'cleanup_verified':False,'whole_scope_complete':False}
        self._completed_proof = deepcopy(proof)
        return proof

    def save_originals(self, directory):
        """Persist the two accepted exact bodies in a NEW private directory.

        Called explicitly by the approved normal driver after its own GET. No
        request, credential lookup or reserialization of a body takes place.
        Receipt identity hashes remain claims, not authenticated HTTP subjects.
        """
        now = self._require('DONE',stage='save_originals')
        directory = Path(directory).absolute()
        if not directory.parent.is_dir() or any(p.is_symlink() for p in (directory,*directory.parents)):
            raise ValueError('C_OWNER_ORIGINAL_NEW_DIRECTORY_REQUIRED')
        directory.mkdir(mode=0o700)
        refs = {}
        for name, body in (('create_body',self._create_raw),('get_body',self._get_raw)):
            path = directory/(name+'.json')
            descriptor = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(descriptor,'wb') as stream:
                stream.write(body); stream.flush(); os.fsync(stream.fileno())
            refs[name] = {'path':str(path),'sha256':sha256_hex(body)}
        receipt = {'schema':'guard-owned-stored-HTTP-original-receipt/1',
            'scope_sha256':sha256_hex(canonical_json(self._scope)),
            'session':self._scope['session'],'target_sha256':self._scope['target_sha256'],
            'owner_principal_claim_sha256':self._scope['owner_principal_sha256'],
            'saved_at':now.isoformat(),'originals':refs,
            'HTTP_principal_authenticated':False,'store_worker_verified':False,
            'whole_scope_complete':False}
        path = directory/'receipt.json'
        descriptor = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        encoded = canonical_json(receipt)
        with os.fdopen(descriptor,'wb') as stream:
            stream.write(encoded); stream.flush(); os.fsync(stream.fileno())
        self._state = 'ORIGINALS_SAVED'
        return {'originals':refs,'receipt':{'path':str(path),'sha256':sha256_hex(encoded)},
            'HTTP_principal_authenticated':False,'store_worker_verified':False,'whole_scope_complete':False}

    def invalidate(self):
        """The owner must invalidate on restart, target change or unverified cleanup."""
        self._state = 'INVALIDATED'

    def save_product_capture(self, directory, *, owned_pod_generation):
        """Save accepted HTTP bytes and their immutable proof before teardown.

        Generation fields are caller-supplied claims, not a live Pod lookup.
        The returned proof ref is also the input to the existing post-GET
        cleanup collector. Final product staging can occur after teardown.
        """
        self._require('DONE',stage='save_product_capture')
        generation = owned_pod_generation
        required = {'pod_uid','container_id','engine_image_id'}
        if (type(generation) is not dict or set(generation) not in (required,required|{'node_name'})
                or any(type(v) is not str or not 0<len(v)<=512 for v in generation.values())
                or not re.fullmatch('[A-Za-z0-9_.:-]{1,128}',generation['pod_uid'])
                or not re.fullmatch('containerd://[0-9a-f]{64}',generation['container_id'])
                or self._completed_proof is None):
            raise ValueError('C_OWNER_PRODUCT_GENERATION_REQUIRED')
        proof = deepcopy(self._completed_proof)
        proof['owned_pod_generation'] = deepcopy(generation)
        saved = self.save_originals(directory)
        directory = Path(directory).absolute()
        def write(name, value):
            raw = canonical_json(value);path = directory/name
            fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            return {'path':str(path),'sha256':sha256_hex(raw)}
        proof_ref = write('normal-owner-pair.json',proof)
        capture = {'schema':'guard-owned-stored-product-capture/1',
            **{k:self._scope[k] for k in ('environment_sha256','target_sha256','session')},
            'owner_principal_claim_sha256':self._scope['owner_principal_sha256'],
            'proof':proof_ref,'receipt':saved['receipt'],**saved['originals']}
        return {'capture':write('normal-capture.json',capture),'proof':proof_ref,
            'HTTP_principal_authenticated':False,'store_worker_verified':False,'whole_scope_complete':False}
