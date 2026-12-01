"""Owned OBS01/PLT12 auth witnesses, with separate sealed sessions."""
import ast
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session,asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_scheduler_flow_sources import source_profile_for_session
from .sglang_serving_sources import assess_inventory
from .sglang_audit_auth_preparation import release
from .sglang_audit_auth_recording import parse_recording
from .sglang_audit_auth_sensor import paths,SLOTS

SCHEMA='guard-sglang-audit-auth-recording-capture/1'


def parse_packet(packet,prepared,*,slot,action):
    validate_session(prepared);selected=prepared['audit_auth'][slot];settings,_,_=paths(slot)
    records=parse_files(packet,session=selected['session'],settings_sha256=selected['assets'][settings]['sha256'],
        action=action,capture_schema=SCHEMA,recording_parser=partial(parse_recording,prepared=selected))
    collected=any(r['summary']['physical_process_binding_verified'] and any(c['source_pair_verified']
        and c['phase']=='RETURN' and type(c['auth_allowed']) is bool for c in r['summary']['auth_calls']) for r in records)
    return {'schema':'guard-sglang-audit-auth-candidate-collection/1','slot':slot,'session':selected['session'],'action':action,
        'recordings':records,'auth_call_metadata_collected':collected,'sealed_observer_files_collected':True,
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps':sorted({g for r in records for g in r['summary']['gaps']}|{'native_producer_unregistered',
            'actual_principal_audit_record_or_copy_treatment_unverified'}),
        'producer_authenticated':False,'principal_identity_verified':False,'audit_record_delivery_verified':False,
        'copy_treatment_verified':False,'runtime_qualified':False,'gpu_execution':False,'whole_scope_complete':False}


def contract(env,prepared,slot,action='read'):
    validate_session(prepared)
    if (env.engine.name!='sglang' or env.engine.version!=prepared['version'] or type(slot) is not str or slot not in SLOTS
            or prepared.get('audit_auth_integrated') is not True or action not in {'read','seal'}):raise ValueError('SGLANG_AUDIT_AUTH_COLLECTION_SCOPE_INVALID')
    selected=prepared['audit_auth'][slot];row=release(env.engine.version);profile=source_profile_for_session(env.engine.version,prepared)
    if row['source_commit']!=profile['source_commit']:raise ValueError('SGLANG_AUDIT_AUTH_SOURCE_BASE_CHANGED')
    for path,metadata in row['sources'].items():
        if path in profile['sources'] and profile['sources'][path]!=metadata:raise ValueError('SGLANG_AUDIT_AUTH_SOURCE_CONFLICT')
        profile['sources'][path]=metadata
    reader=profile['inventory_script']
    node,=[n for n in ast.parse(reader).body if isinstance(n,ast.Assign) and len(n.targets)==1
        and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='FILES']
    files=sorted(set(ast.literal_eval(node.value))|{p.removeprefix('sglang/') for p in row['sources']})
    reader=reader.replace(ast.get_source_segment(reader,node),'FILES = '+repr(tuple(files)),1)
    profile['inventory_script'],profile['inventory_script_sha256']=reader,sha256_hex(reader.encode())
    profile['groups']={'audit_auth_candidate':sorted(row['sources'])}
    asset=asset_inventory_profile(prepared);settings,_,_=paths(slot)
    template=(Path(__file__).with_name('assets')/'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    reader=template.replace('__GUARD_SESSION__',repr(selected['session'])).replace('__GUARD_SETTINGS_SHA256__',repr(selected['assets'][settings]['sha256'])).replace(
        '__GUARD_ACTION__',repr(action)).replace('__GUARD_SETTINGS_NAME__',repr(settings)).replace('__GUARD_CAPTURE_SCHEMA__',repr(SCHEMA))
    def launch(target,container):
        if container.get('command')!=prepared['launch_command']:raise ValueError('SGLANG_AUDIT_AUTH_LAUNCH_UNVERIFIED')
        verify_launch(target,container,version=env.engine.version,candidate_command=prepared['launch_command'])
    return {'source_profile':profile,'source_group':'audit_auth_candidate','assess_sources':assess_inventory,
        'asset_profile':asset['reader'],'assess_assets':asset['assess'],'verify_launch':launch,
        'reader_source':reader,'reader_source_sha256':sha256_hex(reader.encode()),
        'project':partial(parse_packet,prepared=deepcopy(prepared),slot=slot,action=action)}
