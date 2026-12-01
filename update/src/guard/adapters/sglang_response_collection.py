"""Owned response-store observer capture; no principal or worker completion."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session,asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_response_recording import parse_recording
from .sglang_scheduler_flow_sources import source_profile_for_session
from .sglang_response_preparation import release
from .sglang_serving_sources import assess_inventory

SCHEMA='guard-sglang-response-recording-capture/1'


def parse_packet(packet,prepared,*,action):
    validate_session(prepared);selected=prepared['stored_responses']
    records=parse_files(packet,session=selected['session'],settings_sha256=selected['assets']['responses-settings.json']['sha256'],
        action=action,capture_schema=SCHEMA,recording_parser=partial(parse_recording,prepared=selected))
    collected=any(r['summary']['physical_process_binding_verified'] and any(
        p['point']=='OpenAIServingResponses.create_responses' and p['source_pair_verified'] and p['phase']=='RETURN'
        for p in r['summary']['calls']) for r in records)
    return {'schema':'guard-sglang-response-candidate-collection/1','session':selected['session'],'action':action,
        'recordings':records,'sealed_observer_files_collected':True,'create_call_metadata_collected':collected,
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps':sorted({g for r in records for g in r['summary']['gaps']}|{'native_producer_unregistered',
            'actual_principal_object_owner_unverified','actual_scheduler_worker_gpu_and_delivery_effect_unverified'}),
        'producer_authenticated':False,'runtime_qualified':False,'gpu_execution':False,'whole_scope_complete':False}


def contract(env,prepared,action='read'):
    validate_session(prepared)
    if (env.engine.name!='sglang' or env.engine.version!=prepared['version'] or prepared.get('stored_responses_integrated') is not True
            or action not in {'read','seal'}):raise ValueError('SGLANG_RESPONSE_COLLECTION_SCOPE_INVALID')
    selected=prepared['stored_responses'];profile=source_profile_for_session(env.engine.version,prepared);row=release(env.engine.version)
    if row['source_commit']!=profile['source_commit']:raise ValueError('SGLANG_RESPONSE_SOURCE_BASE_CHANGED')
    for path,metadata in row['sources'].items():
        if path not in profile['sources'] or profile['sources'][path]!=metadata:raise ValueError('SGLANG_RESPONSE_SOURCE_CONFLICT')
    profile['groups']={'response_candidate':sorted(row['sources'])}
    asset=asset_inventory_profile(prepared)
    template=(Path(__file__).with_name('assets')/'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    source=template.replace('__GUARD_SESSION__',repr(selected['session'])).replace('__GUARD_SETTINGS_SHA256__',repr(selected['assets']['responses-settings.json']['sha256'])).replace(
        '__GUARD_ACTION__',repr(action)).replace('__GUARD_SETTINGS_NAME__',repr('responses-settings.json')).replace('__GUARD_CAPTURE_SCHEMA__',repr(SCHEMA))

    def launch(target,container):
        if container.get('command')!=prepared['launch_command']:raise ValueError('SGLANG_RESPONSE_LAUNCH_UNVERIFIED')
        verify_launch(target,container,version=env.engine.version,candidate_command=prepared['launch_command'])

    return {'source_profile':profile,'source_group':'response_candidate','assess_sources':assess_inventory,
        'asset_profile':asset['reader'],'assess_assets':asset['assess'],'verify_launch':launch,
        'reader_source':source,'reader_source_sha256':sha256_hex(source.encode()),
        'project':partial(parse_packet,prepared=deepcopy(prepared),action=action)}
