"""Selected original installation metadata -> same worker/native case evidence.

No new probe, import hook or engine is created. Metadata agreement is not
capture authority, a loaded protocol-class proof or independent clock approval.
"""
from copy import deepcopy
from pathlib import Path
import os
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from guard.executors.base import DraftArtifact
from guard.executors.http_common import incomplete_artifact_capture
from .response_installation import review_response_source_probe,ROOT_ID
from .response_option_review import review_native_option_application
from .response_native import _points
from .response_startup import StartupCollector,review_startup_original
from .response_startup_execution import StartupNativeResponseContentExecutor,review_startup_native_response_report
from .response_native_review import ARTIFACT as NATIVE
from .response_wire import ARTIFACT as WIRE
from .field_originals import _original,_report_graph,_reader_for_report

CAPTURE='sglang-response-installation-capture.json'
STDOUT='sglang-response-installation-stdout.json'
STATUS='sglang-response-installation-activation.json'
LIMIT=2*1024**2


def _capture(capture,env,target,prepared):
    fields={'schema','status','plan','policy','environment','attempt_id','target_sha256','binding_sha256',
        'config','installation_envelope','raw_stdout','raw_stdout_sha256','launch_argv_sha256','review','whole_scope_complete'}
    if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-response-case-inputs/1'
            or prepared.get('check_id')!='REQ-13' or prepared.get('version')!=env.engine.version
            or type(capture) is not dict or set(capture)!=fields
            or capture['schema']!='guard-sglang-selected-response-source-collection/1'
            or capture['status']!='METADATA_MATCH' or capture['whole_scope_complete'] is not False
            or capture['environment']!=env.ref().model_dump(mode='json')
            or any(capture[k]!=prepared[v] for k,v in (('plan','plan_ref'),('policy','policy_ref'),('environment','environment_ref'),
                ('attempt_id','attempt_id'),('target_sha256','target_sha256')))
            or capture['target_sha256']!=sha256_hex(canonical_json(target))
            or capture['binding_sha256']!=sha256_hex(canonical_json(target['kubernetes']))
            or type(capture['raw_stdout']) is not bytes or not 0<len(capture['raw_stdout'])<=LIMIT
            or capture['raw_stdout_sha256']!=sha256_hex(capture['raw_stdout'])):
        raise ValueError('C_RESPONSE_ACTIVATION_SOURCE_SCOPE_CHANGED')
    review=review_response_source_probe(env,target,attempt_id=prepared['attempt_id'],config=capture['config'],
        envelope=capture['installation_envelope'],launch_argv_sha256=capture['launch_argv_sha256'])
    packet=capture['installation_envelope']['packet']
    if (strict_json(capture['raw_stdout'],limit=LIMIT)!=packet or capture['review']!=review
            or review['selected_file_metadata_match_pinned_sources'] is not True):
        raise ValueError('C_RESPONSE_ACTIVATION_SOURCE_ORIGINAL_UNVERIFIED')
    return packet,review


def _worker_scope(packet,context,start_ns,input_kind):
    return bool(packet['actor_before']==packet['actor_after']==context
        and packet['finished_ns']<=start_ns
        and packet['input_kind']==('EXAMPLE' if input_kind=='EXAMPLE' else 'FIELD'))


def review_response_activation(capture,*,env,target,prepared,native_raw,wire_packet):
    """Re-parse both original producers; never consume the saved summary alone."""
    capture=deepcopy(capture);target=deepcopy(target);prepared=deepcopy(prepared);wire_packet=deepcopy(wire_packet)
    packet,source=_capture(capture,env,target,prepared)
    options=review_native_option_application(native_raw,prepared=prepared,wire_packet=wire_packet)
    native=strict_json(native_raw,limit=512*1024)
    worker=_worker_scope(packet,native['context'],native['preparation']['start_ns'],native['input_kind'])
    points=[]
    for point in ('convert','builder'):
        module,_,pin=_points(env.engine.version,prepared['endpoint'])[point]
        path=module.replace('.','/')+'.py'
        rows=[r for r in packet['source_files'] if r['root']==ROOT_ID and r['relative_sha256']==sha256_hex(path.encode())]
        a=native['sources_before'][point];b=native['sources_after'][point]
        matched=bool(len(rows)==1 and worker and rows[0]['sha256']==a['source_sha256']==b['source_sha256']==pin['sha256']
            and rows[0]['identity']==a['source_file_identity']==b['source_file_identity'])
        points.append({'point':point,'source_path':path,'same_worker_file_identity_metadata':matched,
            'installer_mount_read_only_reported':rows[0]['mount']['read_only'] if len(rows)==1 else None})
    files=worker and all(p['same_worker_file_identity_metadata'] for p in points)
    return {'schema':'guard-sglang-response-source-activation-review/1','version':env.engine.version,
        'attempt_id':prepared['attempt_id'],'source_stdout_sha256':capture['raw_stdout_sha256'],
        'source_envelope_sha256':sha256_hex(canonical_json(capture['installation_envelope'])),
        'native_original_sha256':sha256_hex(native_raw),'source_read_before_same_worker_arm':worker,
        'installed_converter_builder_file_metadata_correlated':files,'points':points,
        'cases':[{**case,'source_instance_and_option_observations_correlated':bool(files and case['native_option_internal_and_output_correlated'])}
            for case in options['cases']],
        'protocol_source_metadata_matched':source['selected_file_metadata_match_pinned_sources'],
        'actual_protocol_class_loaded_verified':False,'actual_native_launch_argv_verified':False,
        'native_mount_readonly_enforced':False,'independent_clock_verified':False,
        'actual_source_authority_verified':False,'actual_field_policy_enforcement_verified':False,'whole_check_verified':False}


def _write(draft,workdir,name,raw):
    if any(a.name==name for a in draft.artifacts):raise ValueError('C_RESPONSE_ACTIVATION_ORIGINAL_EXISTS')
    path=Path(workdir)/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('C_RESPONSE_ACTIVATION_OUTPUT_CHANGED')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    draft.artifacts.append(DraftArtifact(name=name,path=path,collector='sglang-selected-response-source-activation/1'))


class InstalledSourceResponseExecutor(StartupNativeResponseContentExecutor):
    def __init__(self,config,*,collect_native,source_capture,runner=None,environ=None):
        if type(source_capture) is not dict:raise ValueError('C_RESPONSE_ACTIVATION_SOURCE_REQUIRED')
        super().__init__(config,collect_native=collect_native,runner=runner,environ=environ)
        self._source_capture=deepcopy(source_capture)

    def run(self,check,env,values,adapter,workdir):
        _,_,target,prepared,_=self.prepare(check,env,values)
        capture=deepcopy(self._source_capture);packet,_=_capture(capture,env,target,prepared)
        collector=self.collect_native;startup=review_startup_original(collector.startup_original,request=collector.request)
        armed=strict_json(collector.armed_original,limit=128*1024)
        if (collector.prepared!=prepared or not _worker_scope(packet,startup['context'],armed['preparation']['start_ns'],startup['input_kind'])):
            raise ValueError('C_RESPONSE_ACTIVATION_WORKER_OR_SOURCE_WINDOW_CHANGED')
        draft=super().run(check,env,values,adapter,workdir)
        state='SOURCE_NATIVE_JOIN_UNVERIFIED';review=None
        try:
            wire=next(a for a in draft.artifacts if a.name==WIRE)
            with wire.path.open('rb') as stream:wire_packet=strict_json(stream.read(256*1024+1),limit=256*1024)
            review=review_response_activation(capture,env=env,target=target,prepared=prepared,
                native_raw=collector.native_original,wire_packet=wire_packet)
            if review['installed_converter_builder_file_metadata_correlated']:state='SOURCE_NATIVE_FILE_METADATA_CORRELATED'
        except (ValueError,TypeError,KeyError,OSError,StopIteration):pass
        try:
            _write(draft,workdir,CAPTURE,canonical_json({k:v for k,v in capture.items() if k!='raw_stdout'}))
            _write(draft,workdir,STDOUT,capture['raw_stdout'])
        except (OSError,ValueError):state='SOURCE_ORIGINAL_PERSISTENCE_INCOMPLETE'
        if state!='SOURCE_NATIVE_FILE_METADATA_CORRELATED':
            draft=incomplete_artifact_capture(draft)
            draft.abort_reason=(draft.abort_reason+'; ' if draft.abort_reason else '')+'SGLANG_RESPONSE_ACTIVATION_INCOMPLETE'
        try:
            _write(draft,workdir,STATUS,canonical_json({'schema':'guard-sglang-response-source-activation-status/1','state':state,'review':review,
                'actual_source_authority_verified':False,'whole_check_verified':False}))
        except (OSError,ValueError):
            draft=incomplete_artifact_capture(draft)
            draft.abort_reason=(draft.abort_reason+'; ' if draft.abort_reason else '')+'SGLANG_RESPONSE_ACTIVATION_STATUS_UNAVAILABLE'
        return draft


def response_activation_executor(config,*,collect_native,source_capture,runner=None,environ=None):
    if type(collect_native) is not StartupCollector:raise ValueError('C_RESPONSE_ACTIVATION_STARTUP_COLLECTOR_REQUIRED')
    return InstalledSourceResponseExecutor(config,collect_native=collect_native,source_capture=source_capture,runner=runner,environ=environ)


def review_response_activation_report(store,report_ref,evidence_ref):
    original=review_startup_native_response_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    env=store.resolve(evd.environment)
    capture,_=_original(store,evd,CAPTURE,LIMIT);stdout,_=_original(store,evd,STDOUT,LIMIT)
    target,_=_original(store,evd,'sglang-response-target.json',256*1024)
    prepared,_=_original(store,evd,'sglang-response-case-inputs.json',256*1024)
    native,_=_original(store,evd,NATIVE,512*1024);wire,_=_original(store,evd,WIRE,256*1024)
    capture=strict_json(capture,limit=LIMIT);capture['raw_stdout']=stdout
    review=review_response_activation(capture,env=env,target=strict_json(target,limit=256*1024),prepared=strict_json(prepared,limit=256*1024),
        native_raw=native,wire_packet=strict_json(wire,limit=256*1024))
    # The status summary is independently recomputed; it is not source evidence.
    saved,_=_original(store,evd,STATUS,LIMIT);saved=strict_json(saved,limit=LIMIT)
    expected={'schema':'guard-sglang-response-source-activation-status/1',
        'state':'SOURCE_NATIVE_FILE_METADATA_CORRELATED' if review['installed_converter_builder_file_metadata_correlated'] else 'SOURCE_NATIVE_JOIN_UNVERIFIED',
        'review':review,'actual_source_authority_verified':False,'whole_check_verified':False}
    if saved!=expected:raise ValueError('C_RESPONSE_ACTIVATION_SAVED_SUMMARY_CHANGED')
    return {**original,'schema':'guard-sglang-response-source-activation-report/1','source_activation_review':review,
        'actual_source_authority_verified':False,'whole_check_verified':False}


def recipe_files():
    from .response_installation import recipe_files as source
    from .response_startup_execution import recipe_files as startup
    return source()|startup()|{Path(__file__)}
