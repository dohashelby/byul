"""Per-selected SGLang executor binding; no shared class/registry replacement.

The owner supplies an actual already-installed Gateway source session through
an in-process context callback. No configuration label creates that capability.
All original requests, normal controls, bodies and judge rules are unchanged.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.executors.base import DraftArtifact
from guard.executors.http_common import incomplete_artifact_capture
from guard.runtime.bounded import strict_json
from .response_gateway_probe import (prepare_response_gateway_observer,create_response_gateway_transport,
    ARTIFACT as AUTH)
from .response_gateway_collection import (collect_response_gateway_observer,
    review_collected_response_gateway_report,_selected_scope)
from .role_probe import build_program,read_probe_receipt
from .gateway_auth_collection import gateway_reader
from .log_collection import prepare_log_outputs,publish_log_original

ARTIFACT='sglang-response-gateway-case-links.json'


@dataclass(frozen=True)
class GatewayObservation:
    gateway_prepared:dict
    expected_subjects:dict
    before_capture:object=None


class ResponseGatewayBinding:
    def __init__(self,opener):
        if not callable(opener):raise ValueError('C_RESPONSE_GATEWAY_OWNER_CALLBACK_REQUIRED')
        self.opener=opener;self.selection=None;self.descriptor=None;self.transport=None
        self.original=None;self.opened=False;self.links=[];self.program=None;self.preparation_sha256=None
        self.preparation=None;self.preparation_changed=False;self.preparation_calls=0
        self.preparation_hashes=[]
        self.before_capture_called=False

    def _note_preparation(self,prepared):
        """One binding owns one preparation document; record every call.

        A later document that differs from the first is never silently
        replaced: the first stays authoritative and the difference is flagged.
        """
        self.preparation_calls+=1
        digest=sha256_hex(canonical_json(prepared))
        self.preparation_hashes.append(digest)
        if self.preparation is None:
            self.preparation=deepcopy(prepared);self.preparation_sha256=digest
            return True
        if digest!=self.preparation_sha256:
            self.preparation_changed=True
            return False
        return True

    def wrap_parent(self,parent,*,check,env,policy,plan,target,prepared,protocol_raw):
        from guard.executors.kubernetes_response_content import route_target_bytes
        routes=strict_json(route_target_bytes(parent.cfg['route_target']),limit=262144)
        selection=dict(check=check,env=env,policy=policy,plan=plan,target=target,route_target=routes,
            attempt_id=prepared['attempt_id'],endpoint=prepared['endpoint'],protocol_raw=protocol_raw)
        # HTTP/1.0 may detach the socket when headers arrive. Record its
        # original response socket for every selected case, not just the
        # first-normal rehearsal; the full run keeps its complete case set.
        selection['observe_closing_socket'] = True
        if not parent.first_normal_only:
            selection['full_request_scope'] = True
        descriptor=prepare_response_gateway_observer(**selection)
        if self.descriptor is not None and self.descriptor!=descriptor:
            raise ValueError('C_RESPONSE_GATEWAY_SELECTED_ATTEMPT_CHANGED')
        self.selection=selection;self.descriptor=descriptor
        self._note_preparation(prepared)
        self.program=build_program(descriptor['scope'],require_monitor=True,
            observe_closing_socket=descriptor.get('observe_closing_socket',False))
        binding=self
        class SelectedParent(type(parent)):
            def _gateway_transport(instance,actual,selected_env,*,bounded=False):
                actual_routes,_=super()._gateway_transport(actual,selected_env,bounded=bounded)
                if actual_routes!=selection['route_target'] or actual!=selection['target']:
                    raise ValueError('C_RESPONSE_GATEWAY_SELECTED_TARGET_CHANGED')
                transport,_=create_response_gateway_transport(selection=selection,runner=instance._kubectl_runner,
                    duration=instance.cfg.get('max_duration_seconds',120),binary=instance.cfg.get('kubectl_binary','kubectl'))
                binding.transport=transport
                return actual_routes,transport
        return SelectedParent(parent.cfg,runner=parent._kubectl_runner,environ=parent._environ,
            expected_target_sha256=parent._expected_target_sha256,
            expected_route_target_sha256=parent._expected_route_target_sha256)

    @contextmanager
    def open(self):
        if self.opened or self.selection is None:raise ValueError('C_RESPONSE_GATEWAY_ATTEMPT_ALREADY_OPENED')
        self.opened=True
        with self.opener(self.selection,deepcopy(self.descriptor)) as original:
            if type(original) is not GatewayObservation:raise ValueError('C_RESPONSE_GATEWAY_ACTUAL_SOURCE_CALLBACK_REQUIRED')
            prepared=deepcopy(original.gateway_prepared);subjects=deepcopy(original.expected_subjects)
            _selected_scope(prepared,selection=self.selection,descriptor=self.descriptor)
            gateway_reader(prepared,env=self.selection['env'],policy=self.selection['policy'])
            callback=original.before_capture
            if (callback is not None and not callable(callback)
                    or prepared.get('schema')=='guard-sglang-req13-inference-preparation/1' and callback is None):
                raise ValueError('C_RESPONSE_GATEWAY_INFERENCE_BEFORE_CAPTURE_CALLBACK_REQUIRED')
            if (type(subjects) is not dict or set(subjects)!=set(self.descriptor['gateway_cases'])
                    or any(type(v) is not str or v not in {'general','admin'} for v in subjects.values())):
                raise ValueError('C_RESPONSE_GATEWAY_CASE_INPUTS_REQUIRED')
            self.original=GatewayObservation(prepared,subjects,callback)
            yield

    def record_response(self,request,response,wire_row):
        recording=response.get('sglang_auth_receipt')
        parsed=read_probe_receipt(recording,self.descriptor['scope']);receipt=parsed['receipt']
        if (not parsed['source_receipt_closed'] or receipt is None or receipt['header'] is None
                or receipt['logical_id_sha256']!=sha256_hex(request['id'].encode())
                or receipt['header']['request_id_origin']!='RESPONSE_HEADER'
                or receipt['header']['status']!=response['outcome']):
            raise ValueError('C_RESPONSE_GATEWAY_CLIENT_KEY_REQUIRED')
        if any(r['case']==request['id'] for r in self.links):raise ValueError('C_RESPONSE_GATEWAY_CLIENT_CASE_REUSED')
        self.links.append({'case':request['id'],'request_fixture_sha256':wire_row['request_fixture_sha256'],
            'probe_body_utf8_sha256':wire_row['probe_body_utf8_sha256'],
            'request_sha256':receipt['header']['response_header_sha256'],
            'receipt_recording_sha256':sha256_hex(canonical_json(recording))})

    def collect(self,draft,*,recorder,workdir):
        complete=False
        checkpoint=None;checkpoint_pending=False
        try:
            if self.original is None or self.transport is None:raise ValueError('C_RESPONSE_GATEWAY_SOURCE_NOT_OPEN')
            if self.original.before_capture is not None:
                checkpoint_pending=True
                if self.before_capture_called:raise ValueError('C_RESPONSE_GATEWAY_BEFORE_CAPTURE_ALREADY_USED')
                self.before_capture_called=True
                checkpoint=validate_before_capture_checkpoint(self.original.before_capture(),
                    prepared=self.original.gateway_prepared,expected_subjects=self.original.expected_subjects,
                    endpoint=self.descriptor['endpoint'])
                checkpoint_pending=False
            collect_response_gateway_observer(draft,transport=self.transport,descriptor=self.descriptor,
                gateway_prepared=self.original.gateway_prepared,expected_subjects=self.original.expected_subjects,
                selection=self.selection,workdir=workdir)
            cases=self.descriptor['gateway_cases']
            complete=(not recorder.loss and len(self.links)==len(cases) and {r['case'] for r in self.links}==set(cases))
        except (OSError,ValueError,RuntimeError):
            pass # Preserve original responses/draft. Never log arbitrary errors or resend.
        if not complete:
            draft=incomplete_artifact_capture(draft)
            reason=('SGLANG_RESPONSE_GATEWAY_BEFORE_CAPTURE_INCOMPLETE' if checkpoint_pending
                    else 'SGLANG_RESPONSE_GATEWAY_COLLECTION_INCOMPLETE')
            draft.abort_reason=(draft.abort_reason+'; ' if draft.abort_reason else '')+reason
        if checkpoint is not None:
            name='sglang-response-gateway-before-capture.json'
            path=prepare_log_outputs(workdir,[name])[name]
            publish_log_original(path,canonical_json({'schema':'guard-sglang-response-gateway-before-capture/1',
                'preparation_sha256':sha256_hex(canonical_json(self.original.gateway_prepared)),
                'checkpoint':checkpoint,'producer_authenticated':False,'whole_check_verified':False}))
            draft.artifacts.append(DraftArtifact(name=name,path=path,collector='sglang-response-gateway-before-capture/1'))
        packet={'schema':'guard-sglang-response-gateway-case-links/1','preparation_sha256':self.preparation_sha256,
            'scope_sha256':self.descriptor['scope_sha256'],'rows':self.links,'metadata_failures':recorder.loss,
            'collection_complete':complete,'actual_actor_authority_verified':False,'whole_check_verified':False}
        path=prepare_log_outputs(workdir,[ARTIFACT])[ARTIFACT];publish_log_original(path,canonical_json(packet))
        draft.artifacts.append(DraftArtifact(name=ARTIFACT,path=path,collector='sglang-response-gateway-selected/1'))
        return draft


def validate_before_capture_checkpoint(value,*,prepared,expected_subjects,endpoint):
    fields={'schema','phase','scope_sha256','approved_auth_config_sha256','cases','context','monotonic_ns','runtime_source',
        'source_code_unchanged','same_process_context_checked','readiness_only','request_decision_observed',
        'actual_actor_authority_verified','producer_authenticated','independent_clock_verified','whole_check_verified'}
    scope=prepared['scope']
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-gateway-loaded-auth-checkpoint/1'
            or value['phase']!='AFTER_REQUESTS' or value['scope_sha256']!=prepared['scope_sha256']
            or value['approved_auth_config_sha256']!=scope['approved_auth_config_sha256'] or value['context']!=scope['context']
            or value['runtime_source']!=prepared['runtime_source'] or type(value['monotonic_ns']) is not int
            or not scope['window_ns']['start_ns']<=value['monotonic_ns']<=scope['window_ns']['end_ns']
            or any(value[k] is not True for k in ('source_code_unchanged','same_process_context_checked','readiness_only'))
            or any(value[k] is not False for k in ('request_decision_observed','actual_actor_authority_verified',
                'producer_authenticated','independent_clock_verified','whole_check_verified'))
            or type(value['cases']) is not list or len(value['cases'])!=len(expected_subjects)):
        raise ValueError('C_RESPONSE_GATEWAY_AFTER_CHECKPOINT_CHANGED')
    seen=set()
    for row in value['cases']:
        if (type(row) is not dict or set(row)!={'case','subject','principal_sha256','roles','route','required_roles'}
                or type(row['case']) is not str or row['case'] in seen or row['case'] not in expected_subjects
                or row['subject']!=expected_subjects[row['case']] or row['route']!='POST '+endpoint):
            raise ValueError('C_RESPONSE_GATEWAY_AFTER_CHECKPOINT_CHANGED')
        approved=scope['subjects'][row['subject']]
        if (row['principal_sha256']!=approved['principal_sha256'] or row['roles']!=sorted(approved['roles'])
                or type(row['required_roles']) is not list or not row['required_roles']
                or any(type(r) is not str for r in row['required_roles'])
                or not set(row['required_roles']).intersection(row['roles'])
                or scope.get('profile')=='sglang-req13-single-inference/1' and row['required_roles']!=['inference']):
            raise ValueError('C_RESPONSE_GATEWAY_AFTER_CHECKPOINT_CHANGED')
        seen.add(row['case'])
    if seen!=set(expected_subjects):raise ValueError('C_RESPONSE_GATEWAY_AFTER_CHECKPOINT_CHANGED')
    return deepcopy(value)


def bind_response_gateway(executor,*,open_gateway):
    from .response_wire import ObservedResponseContentExecutor
    if (not isinstance(executor,ObservedResponseContentExecutor) or getattr(executor,'_used',False)
            or getattr(executor,'_response_gateway_binding',None) is not None):
        raise ValueError('C_RESPONSE_GATEWAY_FRESH_SELECTED_EXECUTOR_REQUIRED')
    executor._response_gateway_binding=ResponseGatewayBinding(open_gateway)
    return executor


def review_response_gateway_execution_report(store,report_ref,evidence_ref,*,route_target):
    from .field_originals import _original,_report_graph,_reader_for_report
    from .response_wire import ARTIFACT as WIRE
    from .response_wire_report import review_response_wire_report
    from .role_probe import read_probe_receipt
    original=review_collected_response_gateway_report(store,report_ref,evidence_ref,route_target=route_target)
    wire_review=review_response_wire_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    raw,artifact=_original(store,evd,ARTIFACT,256*1024);packet=strict_json(raw,limit=256*1024)
    wire_raw,_=_original(store,evd,WIRE,256*1024);wire=strict_json(wire_raw,limit=256*1024)
    auth_raw,_=_original(store,evd,AUTH,4*1024**2);auth=strict_json(auth_raw,limit=4*1024**2)
    if (type(packet) is not dict or set(packet)!={'schema','preparation_sha256','scope_sha256','rows','metadata_failures',
            'collection_complete','actual_actor_authority_verified','whole_check_verified'}
            or packet['schema']!='guard-sglang-response-gateway-case-links/1'
            or packet['preparation_sha256']!=wire['preparation_sha256']
            or packet['scope_sha256']!=auth['descriptor']['scope_sha256']
            or type(packet['rows']) is not list or len(packet['rows'])>64
            or type(packet['metadata_failures']) is not int or packet['metadata_failures']!=0
            or packet['collection_complete'] is not True or packet['actual_actor_authority_verified'] is not False
            or packet['whole_check_verified'] is not False or not wire_review['wire_cases_correlated_to_original_samples']):
        raise ValueError('C_RESPONSE_GATEWAY_CASE_LINKS_CHANGED')
    seen=set();scope=auth['descriptor']['scope']
    for row in packet['rows']:
        if type(row) is not dict or set(row)!={'case','request_fixture_sha256','probe_body_utf8_sha256','request_sha256','receipt_recording_sha256'}:
            raise ValueError('C_RESPONSE_GATEWAY_CASE_LINKS_CHANGED')
        case=row['case']
        if type(case) is not str or case in seen:raise ValueError('C_RESPONSE_GATEWAY_CASE_LINKS_CHANGED')
        seen.add(case)
        originals=[w for w in wire['rows'] if w['target']=='gateway' and w['case']==case]
        bindings=[b for b in original['gateway_join']['bindings'] if b['case']==case]
        receipts=[r for r in auth['client_recordings'] if sha256_hex(canonical_json(r))==row['receipt_recording_sha256']]
        if (len(originals)!=1 or len(bindings)!=1 or len(receipts)!=1
                or row['request_fixture_sha256']!=originals[0]['request_fixture_sha256']
                or row['probe_body_utf8_sha256']!=originals[0]['probe_body_utf8_sha256']
                or row['request_sha256']!=bindings[0]['request_sha256']):
            raise ValueError('C_RESPONSE_GATEWAY_CASE_LINKS_CHANGED')
        receipt=read_probe_receipt(receipts[0],scope)['receipt']
        if receipt['logical_id_sha256']!=sha256_hex(case.encode()):raise ValueError('C_RESPONSE_GATEWAY_CASE_LINKS_CHANGED')
    if seen!=set(auth['descriptor']['gateway_cases']):raise ValueError('C_RESPONSE_GATEWAY_CASE_LINKS_CHANGED')
    return {**original,'schema':'guard-sglang-response-gateway-execution-report/1',
        'case_links_artifact_sha256':artifact.sha256,'same_response_body_case_and_header_originals_verified':True,
        'actual_actor_authority_verified':False,'whole_check_verified':False}


def recipe_files():
    from .response_gateway_collection import recipe_files as collection_files
    from .response_wire_report import recipe_files as wire_files
    return collection_files()|wire_files()|{Path(__file__)}
