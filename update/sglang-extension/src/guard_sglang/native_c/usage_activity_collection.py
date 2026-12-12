"""Protected actual activity files, using the existing unchanged C reader."""
from pathlib import Path
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import parse_files
from .usage_activity import prepare_usage_activity,parse_usage_activity,project_file_activation
from .gateway_auth_collection import READER_SHA256

SCHEMA='guard-sglang-usage-activity-capture/1'


def activity_reader(prepared,*,env,policy,action='seal'):
    if action not in {'read','seal'}:raise ValueError('C_USAGE_ACTIVITY_ACTION_UNREVIEWED')
    s=prepared['scope'];_,expected=prepare_usage_activity(env=env,policy=policy,selection_prepared=prepared['selection_preparation'],
        activity_session=s['activity_session'],plan_sha256=s['plan_sha256'],target_sha256=s['target_sha256'],attempt_sha256=s['attempt_sha256'])
    if expected!=prepared:raise ValueError('C_USAGE_ACTIVITY_COLLECTION_PREPARATION_CHANGED')
    template=(Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(template)!=READER_SHA256:raise ValueError('C_USAGE_ACTIVITY_PROTECTED_READER_CHANGED')
    source=template.decode()
    for token,value in [('__GUARD_SESSION__',s['activity_session']),('__GUARD_SETTINGS_SHA256__',prepared['assets']['usage-activity-settings.json']['sha256']),
        ('__GUARD_ACTION__',action),('__GUARD_SETTINGS_NAME__','usage-activity-settings.json'),('__GUARD_CAPTURE_SCHEMA__',SCHEMA)]:source=source.replace(token,repr(value))
    return source


def project_activity_packet(packet,prepared,*,env,policy,action='seal'):
    activity_reader(prepared,env=env,policy=policy,action=action)
    def parse(raw):
        summary=parse_usage_activity(raw,prepared,env=env,policy=policy)
        return [strict_json(line,limit=16384) for line in raw.splitlines()],{**summary,'gaps':[]}
    records=parse_files(packet,session=prepared['scope']['activity_session'],settings_sha256=prepared['assets']['usage-activity-settings.json']['sha256'],
        action=action,capture_schema=SCHEMA,recording_parser=parse)
    return {'schema':'guard-sglang-file-export-activity-collection/1','recordings':records,
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'file_activation_projections':[project_file_activation(r['summary']) for r in records],
        'target_generation_and_pre_engine_launch_binding_verified':False,'actual_JSON_sender_verified':False,
        'all_reporting_paths_observed':False,'producer_authenticated':False,'whole_check_verified':False}
