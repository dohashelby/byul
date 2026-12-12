"""Separate source-bound buffer recording and unchanged protected FD reader."""
from copy import deepcopy
from functools import partial
from pathlib import Path
from dataclasses import fields
import uuid,re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_input_preparation import validate_session
from .sglang_reuse_a_input_sources import release
from .sglang_reuse_a_sampling_preparation import sampling_worker_bootstrap
from .sglang_reuse_a_identity_collection import parse_files,READER_TEMPLATE_SHA256
from .sglang_reuse_a_identity_recording import canonical
from .sglang_reuse_a_recording_context import _integer
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_buffer_sources import buffer_source_bundle,SglangReuseABufferSite,CATALOG_SHA256,METRICS_SHA256
from .sglang_reuse_a_buffer_session import (RECEIPT,validate_buffer_metadata,buffer_start_metadata,review_buffer_events)

CAPTURE='guard-sglang-buffer-recording-capture/1'


def _prepare(prepared,sites,source_receipt_sha256,session):
    from guard.adapters.vllm_file_read_sensor import dependency
    validate_session(prepared)
    if (prepared['slot']!='req08' or type(prepared.get('cohort_selection_scopes')) is not dict
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None or session==prepared['session']
            or not _hash(source_receipt_sha256) or type(sites) is not list):
        raise ValueError('SGLANG_BUFFER_CAPTURE_COHORT_REQUIRED')
    assets=dict(sampling_worker_bootstrap(prepared,tool_id=3)['assets'])
    assets.update(buffer_source_bundle(prepared)['assets']);root=Path(__file__).parent
    assets['owned_a/sglang_reuse_a_buffer_session.py']=dependency(root/'sglang_reuse_a_buffer_session.py',None)
    config=dict(schema='guard-native-lifecycle-settings/1',session=session,
        output_dir='/guard-lifecycle/data/'+session,control_path='/guard-lifecycle/data/'+session+'/SEALED')
    assets['buffer-'+session+'.json']=canonical_json(config)
    receipt=dict(schema=RECEIPT,version=prepared['version'],session=session,input_session=prepared['session'],
        cohort_sha256=sha256_hex(canonical_json(prepared['cohort_selection_scopes'])),
        private_key_sha256=prepared['private_files']['input-path-req08-key.json']['sha256'],
        source_receipt_sha256=source_receipt_sha256,source_commit=release(prepared['version'])['source_commit'],
        config=config,config_sha256=sha256_hex(canonical_json(config)),sites=deepcopy(sites),
        catalog_sha256=CATALOG_SHA256,utility_sha256=METRICS_SHA256,
        assets={n:dict(bytes=len(raw),sha256=sha256_hex(raw)) for n,raw in assets.items()})
    validate_buffer_metadata(receipt,prepared['cohort_selection_scopes']);return assets,receipt


def prepare_buffer_session(prepared,*,sites,source_receipt_sha256,session=None):
    if type(sites) is not tuple or len(sites)!=5 or any(type(s) is not SglangReuseABufferSite for s in sites):
        raise ValueError('SGLANG_BUFFER_CAPTURE_SITES_INVALID')
    metadata=[{f.name:getattr(s,f.name) for f in fields(s) if f.name!='code'} for s in sites]
    return _prepare(prepared,metadata,source_receipt_sha256,uuid.uuid4().hex if session is None else session)


def validate_buffer_session(receipt,prepared):
    if type(receipt) is not dict:raise ValueError('SGLANG_BUFFER_CAPTURE_RECEIPT_INVALID')
    assets,expected=_prepare(prepared,receipt.get('sites'),receipt.get('source_receipt_sha256'),receipt.get('session'))
    if receipt!=expected:raise ValueError('SGLANG_BUFFER_CAPTURE_RECEIPT_UNMATCHED')
    return assets


def parse_buffer_recording(raw,*,receipt,prepared):
    validate_buffer_session(receipt,prepared)
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2:raise ValueError('SGLANG_BUFFER_WIRE_BOUND')
    lines=raw.splitlines(keepends=True)
    if not 1<=len(lines)<=1032:raise ValueError('SGLANG_BUFFER_WIRE_BOUND')
    rows=[];events=[];previous='0'*64;last=0;context=None;reason=None;session_gaps=set()
    for i,line in enumerate(lines):
        row=strict_json(line,limit=65536)
        if (type(row) is not dict or set(row)!={'seq','event','payload','previous_sha256','monotonic_ns'}
                or canonical(row)!=line or type(row['seq']) is not int or row['seq']!=i or row['previous_sha256']!=previous
                or not _integer(row['monotonic_ns']) or row['monotonic_ns']<last or type(row['payload']) is not dict or reason is not None):
            raise ValueError('SGLANG_BUFFER_WIRE_CHAIN_INVALID')
        event,payload=row['event'],row['payload']
        if i==0:
            context=payload.get('context');expected=buffer_start_metadata(receipt,context,
                sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_buffer_session.py']['sha256'])
            if event!='START' or payload!=expected:raise ValueError('SGLANG_BUFFER_WIRE_START_UNMATCHED')
        elif event=='END':
            if set(payload)!={'reason'} or payload['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'}:
                raise ValueError('SGLANG_BUFFER_WIRE_END_INVALID')
            reason=payload['reason']
        elif event=='BUFFER_SESSION_GAP':
            if (set(payload)!={'code'} or payload['code'] not in {'event_rejected','recording_bound'}
                    or payload['code'] in session_gaps):raise ValueError('SGLANG_BUFFER_WIRE_GAP_INVALID')
            session_gaps.add(payload['code'])
        elif event in {'SG_BUFFER_SAMPLE','SG_BUFFER_GAP'}:
            if event=='SG_BUFFER_SAMPLE' and (payload.get('context')!=context
                    or not _integer(payload.get('observed_ns'))
                    or not rows[0]['monotonic_ns']<=payload['observed_ns']<=row['monotonic_ns']):
                raise ValueError('SGLANG_BUFFER_WIRE_EVENT_CLOCK_UNMATCHED')
            events.append((event,payload))
        else:raise ValueError('SGLANG_BUFFER_WIRE_EVENT_INVALID')
        rows.append(row);last=row['monotonic_ns'];previous=sha256_hex(line)
    summary=review_buffer_events(events,receipt=receipt,scopes=prepared['cohort_selection_scopes'],context=context,include_samples=True)
    gaps=set(summary['gaps'])
    if reason!='SEALED':gaps.add('buffer_sealed_cutoff_unverified')
    if 'event_rejected' in session_gaps:gaps.add('buffer_session_event_rejected')
    if 'recording_bound' in session_gaps:gaps.add('buffer_session_recording_bound')
    return rows,dict(schema='guard-sglang-buffer-recording-summary/1',context=context,recording_closed=reason is not None,
        **{k:v for k,v in summary.items() if k!='gaps'},gaps=sorted(gaps),physical_process_binding_verified=False)


def project_buffer_capture(packet,*,receipt,prepared,action='seal'):
    validate_buffer_session(receipt,prepared)
    records=parse_files(packet,session=receipt['session'],settings_sha256=receipt['config_sha256'],action=action,
        capture_schema=CAPTURE,recording_parser=partial(parse_buffer_recording,receipt=receipt,prepared=prepared))
    return dict(schema='guard-sglang-buffer-capture-projection/1',recordings=records,
        actual_client_recipient_verified=False,resource_return_verified=False,complete_request_work_verified=False,
        source_target_actor_qualified=False,producer_authenticated=False,whole_scope_complete=False)


def buffer_capture_contract(receipt,prepared,*,reader_template,action='seal'):
    validate_buffer_session(receipt,prepared)
    if type(reader_template) is not bytes or sha256_hex(reader_template)!=READER_TEMPLATE_SHA256 or action not in {'read','seal'}:
        raise ValueError('SGLANG_BUFFER_READER_UNMATCHED')
    source=reader_template.decode()
    for token,value in {'__GUARD_SESSION__':receipt['session'],'__GUARD_SETTINGS_SHA256__':receipt['config_sha256'],
            '__GUARD_ACTION__':action,'__GUARD_SETTINGS_NAME__':'buffer-'+receipt['session']+'.json','__GUARD_CAPTURE_SCHEMA__':CAPTURE}.items():
        if source.count(token)!=1:raise ValueError('SGLANG_BUFFER_READER_TEMPLATE_INVALID')
        source=source.replace(token,repr(value))
    return dict(session=receipt['session'],reader_source=source,reader_source_sha256=sha256_hex(source.encode()),
        template_sha256=READER_TEMPLATE_SHA256,receipt_sha256=sha256_hex(canonical_json(receipt)),
        required_assets=deepcopy(receipt['assets']),required_private_files=deepcopy(prepared['private_files']),
        project=partial(project_buffer_capture,receipt=deepcopy(receipt),prepared=deepcopy(prepared),action=action),
        current_target_and_assets_verified=False,producer_authenticated=False)


def buffer_loader_bootstrap(receipt,prepared):
    """Explicit extra loader asset; existing session receipt assets stay intact."""
    from guard.adapters.vllm_file_read_sensor import dependency
    assets=validate_buffer_session(receipt,prepared)
    name='owned_a/sglang_reuse_a_buffer_loader.py'
    assets={**assets,name:dependency(Path(__file__).with_name(Path(name).name),None)}
    return dict(schema='guard-sglang-buffer-loader-bootstrap/1',assets=assets,
        required_assets={n:dict(bytes=len(raw),sha256=sha256_hex(raw)) for n,raw in assets.items()},
        parent_receipt_sha256=sha256_hex(canonical_json(receipt)),
        module='owned_a.sglang_reuse_a_buffer_loader',function='configure_buffer_loader',
        configure_order='Existing input configure -> selected buffer configure -> existing private base.install/Finder; before protocol imports',
        source_input='Actual installed three protocol files and actual filenames, catalog SHA and same source receipt; no engine import for probing',
        context_input='Existing exact case registry.request_context, same protected input key, actual immutable base fields/context and checked metrics utility',
        installed=False,producer_authenticated=False,whole_scope_complete=False)


def buffer_install_bootstrap(receipt,prepared):
    """Protected optional install spec; not a current target or issuer grant."""
    from guard.adapters.vllm_file_read_sensor import dependency
    recipe=buffer_loader_bootstrap(receipt,prepared)
    name='owned_a/sglang_reuse_a_buffer_install.py'
    input_assets=validate_session(prepared)
    if any(n in recipe['assets'] and recipe['assets'][n]!=raw for n,raw in input_assets.items()):
        raise ValueError('SGLANG_BUFFER_INPUT_BOOTSTRAP_ASSET_CONFLICT')
    assets={**recipe['assets'],**input_assets,name:dependency(Path(__file__).with_name(Path(name).name),None)}
    metadata={n:dict(bytes=len(raw),sha256=sha256_hex(raw)) for n,raw in assets.items()}
    return dict(schema='guard-sglang-buffer-input-bootstrap/1',assets=assets,required_assets=metadata,
        parent_receipt_sha256=recipe['parent_receipt_sha256'],
        spec=dict(schema='guard-sglang-buffer-input-install/1',check_id='LIF-04',
            receipt=deepcopy(receipt),asset_metadata=metadata),
        install_keyword='buffer_observer',source_probe='owned_a.sglang_reuse_a_buffer_install.probe_installed_buffer_sources(root)',
        installed=False,producer_authenticated=False,whole_scope_complete=False)
