"""Owned graph capture collection, separate from boot-log reports."""
import ast
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session,asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_graph_preparation import release
from .sglang_graph_recording import parse_recording
from .sglang_serving_sources import assess_inventory
from .sglang_scheduler_flow_sources import source_profile_for_session

SCHEMA='guard-sglang-cuda-graph-recording-capture/1'


def parse_packet(packet,prepared,*,action):
    validate_session(prepared)
    selected=prepared['cuda_graph']
    records=parse_files(packet,session=selected['session'],settings_sha256=selected['assets']['graph-settings.json']['sha256'],
        action=action,capture_schema=SCHEMA,recording_parser=partial(parse_recording,prepared=selected))
    capture_observed=any(r['summary']['physical_process_binding_verified'] and any(
        c['source_pair_verified'] and c['phase']=='RETURN' and c['point']=='FullCudaGraphBackend.capture_one'
        for c in r['summary']['calls']) for r in records)
    return {'schema':'guard-sglang-cuda-graph-candidate-collection/1','session':selected['session'],'action':action,
        'recordings':records,'sealed_observer_files_collected':True,
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'capture_call_metadata_collected':capture_observed,
        'gaps':sorted({g for r in records for g in r['summary']['gaps']}|{'native_producer_unregistered',
            'actual_gpu_capture_and_replay_unverified','input_refresh_output_consumption_and_buffer_lifetime_unverified'}),
        'producer_authenticated':False,'runtime_qualified':False,'gpu_execution':False,'whole_scope_complete':False}


def contract(env,prepared,action='read'):
    validate_session(prepared)
    if (env.engine.name!='sglang' or env.engine.version!=prepared['version'] or prepared.get('cuda_graph_integrated') is not True
            or action not in {'read','seal'}):raise ValueError('SGLANG_GRAPH_COLLECTION_SCOPE_INVALID')
    selected=prepared['cuda_graph'];profile=source_profile_for_session(env.engine.version,prepared)
    row=release(env.engine.version)
    if profile['source_commit']!=row['source_commit']:raise ValueError('SGLANG_GRAPH_SOURCE_BASE_CHANGED')
    for path,metadata in row['sources'].items():
        if path in profile['sources'] and profile['sources'][path]!=metadata:raise ValueError('SGLANG_GRAPH_SOURCE_CONFLICT')
        profile['sources'][path]=metadata
    reader=profile['inventory_script']
    node,=[n for n in ast.parse(reader).body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='FILES']
    files=sorted(set(ast.literal_eval(node.value))|{p.removeprefix('sglang/') for p in row['sources']})
    reader=reader.replace(ast.get_source_segment(reader,node),'FILES = '+repr(tuple(files)),1)
    profile['inventory_script'],profile['inventory_script_sha256']=reader,sha256_hex(reader.encode())
    profile['groups']={'cuda_graph_candidate':sorted(row['sources'])}
    asset=asset_inventory_profile(prepared)
    template=(Path(__file__).with_name('assets')/'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    source=template.replace('__GUARD_SESSION__',repr(selected['session'])).replace('__GUARD_SETTINGS_SHA256__',repr(selected['assets']['graph-settings.json']['sha256'])).replace(
        '__GUARD_ACTION__',repr(action)).replace('__GUARD_SETTINGS_NAME__',repr('graph-settings.json')).replace('__GUARD_CAPTURE_SCHEMA__',repr(SCHEMA))

    def launch(target,container):
        if container.get('command')!=prepared['launch_command']:raise ValueError('SGLANG_GRAPH_LAUNCH_UNVERIFIED')
        verify_launch(target,container,version=env.engine.version,candidate_command=prepared['launch_command'])

    return {'source_profile':profile,'source_group':'cuda_graph_candidate','assess_sources':assess_inventory,
        'asset_profile':asset['reader'],'assess_assets':asset['assess'],'verify_launch':launch,
        'reader_source':source,'reader_source_sha256':sha256_hex(source.encode()),
        'project':partial(parse_packet,prepared=deepcopy(prepared),action=action)}
