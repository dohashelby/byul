"""Passive startup + normal Gateway probe metadata; no inferred admission.

The main-owned launcher decides whether an early normal request is approved
and binds the actual Gateway route/target. This module never changes readiness
or delays an engine. Payloads/credentials/response content are not recorded.
"""
from datetime import datetime
import re
import time
import types
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .collection import _context,_integer
from .initialization import source_profile
from .initialization_analysis import sglang_reuse_b_stage_inventory
from .startup_budget import analyze_startup_capture
from . import supply

PHASES=('before','during','after')
CLOCK_KEYS=('boot_sha256','time_namespace','time_offsets_sha256')
MODEL='Qwen/Qwen2.5-VL-3B-Instruct'


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def _image(value):
    found=re.search(r'(?:^|@)(sha256:[0-9a-f]{64})$',value) if type(value) is str else None
    return found.group(1) if found else None


def request_fingerprint(key,request_id):
    """Reuse the unchanged helper's exact domain/ABI in a private module."""
    helper=types.ModuleType('_guard_sglang_phase_request_identity')
    raw=supply._resource('sglang_request_identity_sensor.py.txt')
    exec(compile(raw,'guard_request_identity_sensor.py','exec',dont_inherit=True,optimize=0),vars(helper))
    return helper.fingerprint(key,'asgi-header',request_id.encode())


def current_probe_context_reader():
    """Private unchanged helper namespace; no shared vLLM module state."""
    module=types.ModuleType('_guard_sglang_phase_context')
    exec(compile(supply.lifecycle_base(),'guard_lifecycle_base.py','exec',dont_inherit=True,optimize=0),vars(module))
    return module._context


def review_saved_readiness(target,start_pod,ready_pod,readiness,response_receipt,response_bytes,*,environment_ref,version):
    """Reuse byte-pinned saved API bodies without upgrading their provenance."""
    source_profile(version)
    if (type(target) is not dict or target.get('environment_ref')!=environment_ref
            or target.get('engine_kind')!='sglang'
            or type(readiness) is not dict or type(response_receipt) is not dict
            or type(response_bytes) is not bytes or not 0<len(response_bytes)<=131072):
        raise ValueError('SGLANG_SAVED_READY_SCOPE_UNVERIFIED')
    engine=target.get('kubernetes',{}).get('engine',{});states=[]
    for pod,expected in ((start_pod,'False'),(ready_pod,'True')):
        try:
            meta,status,spec=pod['metadata'],pod['status'],pod['spec']
            containers=[c for c in status['containerStatuses'] if c.get('name')==engine['container']]
            conditions=[c for c in status['conditions'] if c.get('type')=='Ready']
            if (pod.get('apiVersion')!='v1' or pod.get('kind')!='Pod' or len(containers)!=1 or len(conditions)!=1
                    or conditions[0]['status']!=expected or meta['uid']!=engine['pod_uid'] or meta['name']!=engine['pod']
                    or meta['namespace']!=engine['namespace'] or spec['nodeName']!=engine['node']
                    or type(meta['resourceVersion']) is not str or not meta['resourceVersion']
                    or containers[0]['containerID']!=engine['container_id']
                    or type(engine['restart_count']) is not int or type(containers[0]['restartCount']) is not int
                    or containers[0]['restartCount']!=engine['restart_count'] or _image(engine['image_id']) is None
                    or _image(containers[0]['imageID'])!=_image(engine['image_id'])):raise ValueError
            began=datetime.fromisoformat(containers[0]['state']['running']['startedAt'].replace('Z','+00:00'))
            changed=datetime.fromisoformat(conditions[0]['lastTransitionTime'].replace('Z','+00:00'))
            if began.utcoffset() is None or changed.utcoffset() is None:raise ValueError
            states.append((meta['resourceVersion'],began,changed))
        except (KeyError,TypeError,ValueError,AttributeError):
            raise ValueError('SGLANG_SAVED_READY_POD_UNVERIFIED') from None
    if states[0][0]==states[1][0] or states[0][1]!=states[1][1] or states[0][2]>states[1][2]:
        raise ValueError('SGLANG_SAVED_READY_TRANSITION_UNVERIFIED')
    body=readiness.get('body',{}) if type(readiness) is dict else {}
    current=body.get('target',{}).get('instance',{}).get('current',{})
    same=(all(type(engine.get(k)) is str and engine[k] and engine[k]==current.get(k)
            for k in ('pod_uid','container_id','node','pod','container'))
        and type(current.get('restart_count')) is int and current['restart_count']==engine['restart_count']
        and _image(current.get('image_digest'))==_image(engine.get('image_id'))
        and _image(target.get('engine',{}).get('image_digest'))==_image(engine.get('image_id')))
    ready=(type(readiness.get('http_status')) is int and readiness['http_status']==200
        and body.get('status')=='ok' and body.get('target',{}).get('registration')=='ok'
        and body.get('target',{}).get('verification',{}).get('state')=='ok')
    generated=strict_json(response_bytes,limit=131072);receipt=response_receipt
    matched=(type(receipt) is dict and type(receipt.get('status')) is int and receipt['status']==200
        and type(receipt.get('response_body_bytes')) is int and receipt['response_body_bytes']==len(response_bytes)
        and receipt.get('response_body_sha256')==sha256_hex(response_bytes))
    shape=(type(generated) is dict and type(generated.get('model')) is str
        and type(generated.get('choices')) is list and len(generated['choices'])==1
        and type(generated['choices'][0]) is dict and type(generated['choices'][0].get('message')) is dict
        and type(generated['choices'][0]['message'].get('content')) is str)
    delta=None
    try:
        observed=datetime.fromisoformat(receipt['observed_at'])
        if observed.utcoffset() is not None and observed>=states[1][2]:delta=(observed-states[1][2]).total_seconds()
    except (KeyError,TypeError,ValueError):pass
    policy=body.get('policy',{})
    return {'schema':'guard-sglang-saved-ready-metadata/1','version':version,
        'target_sha256':sha256_hex(canonical_json(target)),
        'pod_uid_sha256':sha256_hex(engine['pod_uid'].encode()),'container_id_sha256':sha256_hex(engine['container_id'].encode()),
        'api_ready_false_to_true_observed':True,'same_running_container':True,
        'gateway_ready_same_target_observed':bool(same and ready),
        'saved_response_bytes_match_receipt':bool(matched),'normal_chat_response_shape_observed':bool(shape and matched),
        'saved_default_policy_state_observed':policy.get('loaded') is True and policy.get('gateway_active') is True and policy.get('profile')=='default',
        'normal_response_after_api_ready_seconds':delta,
        'canonical_source_sha256':{'start_pod':sha256_hex(canonical_json(start_pod)),
            'ready_pod':sha256_hex(canonical_json(ready_pod)),'readiness':sha256_hex(canonical_json(readiness))},
        'before_during_inference_admission_observed':False,'actual_service_admission_verified':False,
        'native_to_gateway_clock_mapping_verified':False,'api_reader_provenance_independently_verified':False,
        'version_binding_independently_verified':False,
        'gpu_preparation_or_termination_verified':False,'producer_authenticated':False,'whole_scope_complete':False,
        'gaps':sorted({'saved_api_reader_provenance_unverified','before_during_normal_requests_unobserved',
            'native_worker_assignment_and_clock_binding_unverified','actual_service_admission_unverified'}
            |({'gateway_ready_target_unverified'} if not same or not ready else set())
            |({'normal_response_unverified'} if not matched or not shape else set()))}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


def _send(url,body,headers,timeout):
    request=Request(url,data=body,headers=headers,method='POST')
    # Do not inherit host proxies, follow redirects, retry, or change routes.
    from urllib.request import ProxyHandler
    opener=build_opener(ProxyHandler({}),_NoRedirect())
    try:response=opener.open(request,timeout=timeout)
    except HTTPError as error:response=error
    with response:return response.code,response.read(131073)


def observe_normal_gateway_request(*,version,phase,attempt_sha256,target_sha256,binding_sha256,
        gateway_url,request_id,key,context_reader,authorization=None,timeout_s=5,sender=None,clock=None):
    """One bounded normal request; main supplies approval, route and local clock.

    Invoke before/during/after only where the launcher supports an approved
    normal early request. There are no readiness waits, retries or GPU calls.
    context_reader must be the unchanged pinned lifecycle helper's _context.
    """
    source_profile(version)
    parsed=urlsplit(gateway_url) if type(gateway_url) is str else None
    if (type(phase) is not str or phase not in PHASES or not all(_hash(v) for v in (attempt_sha256,target_sha256,binding_sha256))
            or parsed is None or parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in ('','/')
            or type(request_id) is not str or re.fullmatch('[A-Za-z0-9_-]{1,128}',request_id) is None
            or type(key) is not bytes or len(key)!=32 or type(timeout_s) is not int or not 1<=timeout_s<=30
            or authorization is not None and (type(authorization) is not str or '\n' in authorization or '\r' in authorization)):
        raise ValueError('SGLANG_NORMAL_PROBE_INPUT_INVALID')
    before=context_reader()
    if not _context(before):raise ValueError('SGLANG_NORMAL_PROBE_CONTEXT_UNVERIFIED')
    clock=clock or time.monotonic_ns;started=clock()
    body=canonical_json({'model':MODEL,'messages':[{'role':'user','content':'hello'}],
        'max_tokens':1,'temperature':0,'stream':False})
    headers={'Content-Type':'application/json','X-Request-Id':request_id}
    if authorization is not None:headers['Authorization']=authorization
    outcome='transport_unavailable';complete=shape=False;body_sha=None;size=None
    try:
        status,raw=(sender or _send)(gateway_url.rstrip('/')+'/v1/chat/completions',body,headers,timeout_s)
        if type(status) is not int or not 100<=status<=599 or type(raw) is not bytes:raise ValueError
        outcome=status;complete=len(raw)<=131072;size=len(raw) if complete else None
        if complete:
            body_sha=sha256_hex(raw)
            try:
                value=strict_json(raw,limit=131072)
                shape=(status==200 and type(value) is dict and value.get('model')==MODEL
                    and type(value.get('choices')) is list and len(value['choices'])==1
                    and type(value['choices'][0]) is dict and type(value['choices'][0].get('message')) is dict
                    and type(value['choices'][0]['message'].get('content')) is str)
            except ValueError:pass
    except Exception:
        # No credential/address/error or output text is retained.
        pass
    finished=clock();after=context_reader()
    if not _integer(started) or not _integer(finished) or finished<started:
        raise ValueError('SGLANG_NORMAL_PROBE_CLOCK_UNVERIFIED')
    return {'schema':'guard-sglang-normal-gateway-phase-probe/1','version':version,'phase':phase,
        'attempt_sha256':attempt_sha256,'target_sha256':target_sha256,'binding_sha256':binding_sha256,
        'request_header_hmac_sha256':request_fingerprint(key,request_id),
        'probe_context':before,'probe_context_after':after if _context(after) else None,
        'current_probe_context_stable':_context(after) and before==after,'started_ns':started,'finished_ns':finished,
        'http_status':outcome if type(outcome) is int else None,'transport_error_observed':type(outcome) is str,
        'response_complete':complete,'response_body_sha256':body_sha,'response_body_bytes':size,
        'normal_chat_shape_observed':bool(shape),'engine_assignment_verified':False,
        'actual_service_admission_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


def analyze_normal_phases(capture,probes,*,environment_ref,target_sha256,attempt_sha256):
    """Compare local probe intervals with source-bound rank0 startup clocks."""
    analyze_startup_capture(capture,environment_ref,target_sha256)
    if type(probes) is not list or len(probes)>3 or not _hash(attempt_sha256):
        raise ValueError('SGLANG_NORMAL_PHASES_INPUT_INVALID')
    records=capture['projection']['recordings'];inventory=sglang_reuse_b_stage_inventory(records)
    verified_records=[r for r in records if r['summary'].get('physical_process_binding_verified') is True
        and r['summary'].get('recording_closed') is True and not r['summary'].get('gaps')
        and not r['summary'].get('source_modules_rejected')
        and not any(v is False for v in r['summary'].get('observer_installations',{}).values())]
    chains=sglang_reuse_b_stage_inventory(verified_records)['worker_chains'];load=[]
    source_versions=[r.get('engine_version') for r in capture.get('source_assessments',[]) if type(r) is dict]
    if len(source_versions)!=2 or source_versions[0]!=source_versions[1]:
        raise ValueError('SGLANG_NORMAL_PHASE_VERSION_UNVERIFIED')
    source_profile(source_versions[0])
    for record in verified_records:
        for call in record['summary']['calls']:
            if (call['point']=='ModelRunner.load_model' and call.get('source_pair_verified') is True
                    and call['phase']=='RETURN' and call.get('tp_rank')==0 and call.get('pp_rank')==0):
                load.append((record['summary']['context'],call))
    results=[];gaps={'engine_request_assignment_unobserved','policy_admission_decision_unobserved',
        'independent_gateway_route_binding_unverified','independent_clock_reader_provenance_unverified'}
    if len(load)!=1:gaps.add('unique_rank_zero_load_interval_unverified')
    if len(chains)!=1:gaps.add('complete_worker_ready_chain_unobserved')
    seen=set()
    fields={'schema','version','phase','attempt_sha256','target_sha256','binding_sha256','request_header_hmac_sha256',
        'probe_context','probe_context_after','current_probe_context_stable','started_ns','finished_ns','http_status',
        'transport_error_observed','response_complete','response_body_sha256','response_body_bytes',
        'normal_chat_shape_observed','engine_assignment_verified','actual_service_admission_verified',
        'producer_authenticated','whole_scope_complete'}
    for probe in probes:
        if (type(probe) is not dict or set(probe)!=fields or probe.get('schema')!='guard-sglang-normal-gateway-phase-probe/1'
                or probe.get('version')!=source_versions[0]
                or type(probe.get('phase')) is not str or probe['phase'] not in PHASES or probe['phase'] in seen
                or probe.get('attempt_sha256')!=attempt_sha256 or probe.get('target_sha256')!=target_sha256
                or probe.get('binding_sha256')!=capture['binding_sha256']
                or probe.get('producer_authenticated') is not False or probe.get('engine_assignment_verified') is not False
                or probe.get('actual_service_admission_verified') is not False or probe.get('whole_scope_complete') is not False
                or not _context(probe.get('probe_context')) or not _context(probe.get('probe_context_after'))
                or probe['probe_context']!=probe['probe_context_after'] or probe.get('current_probe_context_stable') is not True
                or not _integer(probe.get('started_ns')) or not _integer(probe.get('finished_ns'))
                or probe['finished_ns']<probe['started_ns'] or not _hash(probe.get('request_header_hmac_sha256'))
                or any(type(probe[k]) is not bool for k in ('transport_error_observed','response_complete','normal_chat_shape_observed'))
                or not (probe['http_status'] is None or type(probe['http_status']) is int and 100<=probe['http_status']<=599)
                or probe['transport_error_observed']!=(probe['http_status'] is None)
                or probe['response_complete'] and (not _hash(probe['response_body_sha256']) or not _integer(probe['response_body_bytes']) or probe['response_body_bytes']>131072)
                or not probe['response_complete'] and (probe['response_body_sha256'] is not None or probe['response_body_bytes'] is not None)
                or probe['normal_chat_shape_observed'] and (not probe['response_complete'] or probe['http_status']!=200)):
            raise ValueError('SGLANG_NORMAL_PHASE_PROBE_UNVERIFIED')
        seen.add(probe['phase']);correspondence=False;same=False
        if len(load)==1:
            context,call=load[0];same=all(context[k]==probe['probe_context'][k] for k in CLOCK_KEYS)
            if same:
                start,end=probe['started_ns'],probe['finished_ns']
                correspondence=(end<=call['started_ns'] if probe['phase']=='before' else
                    call['started_ns']<=start<=end<=call['finished_ns'] if probe['phase']=='during' else
                    len(chains)==1 and start>=chains[0]['scheduler_ready_return_ns']
                    and chains[0]['context']==context
                    and chains[0]['operations'].get('ModelRunner.load_model')==call['operation'])
        if not correspondence:gaps.add(probe['phase']+'_native_phase_correspondence_unverified')
        results.append({'phase':probe['phase'],'same_native_clock_metadata':same,
            'native_phase_correspondence_observed':bool(correspondence),'probe_sha256':sha256_hex(canonical_json(probe)),
            'started_ns':probe['started_ns'],'finished_ns':probe['finished_ns'],
            'http_status':probe.get('http_status'),'normal_chat_shape_observed':probe.get('normal_chat_shape_observed') is True,
            'engine_assignment_verified':False,'actual_service_admission_verified':False})
    if seen!=set(PHASES):gaps.add('three_normal_phase_requests_unobserved')
    return {'schema':'guard-sglang-normal-startup-phases/1','observations':results,'startup_inventory':inventory,
        'normal_phase_correspondence_observed':seen==set(PHASES) and all(r['native_phase_correspondence_observed'] for r in results),
        'controlled_delay_required':False,'actual_service_admission_verified':False,
        'gpu_preparation_verified':False,'whole_scope_complete':False,'gaps':sorted(gaps)}
