"""SGLang-only installation recipe and non-authorizing SUP-04 projection."""
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
import stat
from . import installation_observation as reader,process_observation

SOURCE_SHA256='d3918f2553dea438169303b53990b697c4ad8f791d2c818ebf9de7685e336b37'
GAPS={'ROOT_SYMLINK_UNVERIFIED','ROOT_ENTRY_BOUND_REACHED','ROOT_INVENTORY_UNVERIFIED','LEGACY_EGG_INFO_UNCOVERED',
    'PTH_FILE_UNVERIFIED','PTH_FILE_BOUND_REACHED','DISTRIBUTION_BOUND_REACHED','REQUIRED_DISTRIBUTION_FILE_MISSING',
    'DISTRIBUTION_NAME_OR_VERSION_UNVERIFIED','DEPENDENCY_BOUND_REACHED','DEPENDENCY_METADATA_UNVERIFIED',
    'DISTRIBUTION_FILES_UNVERIFIED','SELECTED_SOURCE_FILE_UNVERIFIED','ROOT_IDENTITY_OR_ENTRIES_CHANGED',
    'METADATA_OR_SELECTED_SOURCE_CHANGED','METADATA_OR_SELECTED_SOURCE_FINAL_UNVERIFIED','MOUNTINFO_CHANGED_DURING_COLLECTION',
    'CURRENT_ACTOR_OR_MOUNT_NAMESPACE_CHANGED','DISTRIBUTION_IDENTITY_AMBIGUOUS','PACKAGE_METADATA_ROOT_MISSING',
    'CURRENT_ACTOR_OR_MOUNT_INVENTORY_UNVERIFIED','OUTPUT_BYTE_BOUND_REACHED','DESCENDANT_MOUNT_BOUND_REACHED'}


def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def integer(v):return type(v) is int and 0<=v<2**64


def installation_contract(config):
    reader.validate_input(config)
    if not process_observation._context(config['expected_context']):raise ValueError('SGLANG_INSTALLATION_ACTOR_INPUT_INVALID')
    source=files(__package__).joinpath('installation_observation.py').read_bytes()
    helper=files(__package__).joinpath('process_observation.py').read_bytes()
    if reader.sha(source)!=SOURCE_SHA256 or reader.sha(helper)!=reader.PROCESS_SHA256:
        raise ValueError('SGLANG_INSTALLATION_SOURCE_CHANGED')
    stdin=canonical(config)
    if len(stdin)>1048576:raise ValueError('SGLANG_INSTALLATION_INPUT_BYTE_BOUND')
    return {'schema':'guard-sglang-installation-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'stdin':stdin,'stdin_sha256':reader.sha(stdin),'stdout_byte_limit':2097152,
        'dependency_asset':{'name':'guard_sglang_process_observation.py','source':helper,'sha256':reader.PROCESS_SHA256},
        'project':partial(project_installation,config=deepcopy(config)),
        'execution_mode':'selected owned container python -I -S; no package import, .pth execution or engine call',
        'whole_scope_complete':False}


def _file(row):
    fields={'bytes','sha256','identity','group_or_other_writable'}
    if (type(row) is not dict or set(row)!=fields or not integer(row['bytes']) or row['bytes']>4194304
            or not reader.digest(row['sha256']) or type(row['identity']) is not list or len(row['identity'])!=9
            or any(not integer(v) for v in row['identity']) or not stat.S_ISREG(row['identity'][2])
            or row['identity'][8]!=1 or row['bytes']!=row['identity'][5]
            or type(row['group_or_other_writable']) is not bool or row['group_or_other_writable']!=bool(row['identity'][2]&0o022)):
        raise ValueError('SGLANG_INSTALLATION_FILE_UNVERIFIED')


def _mount(row):
    fields={'id','parent_id','device','root_sha256','point_sha256','filesystem_sha256','source_sha256','read_only','options_sha256'}
    if (type(row) is not dict or set(row)!=fields or not integer(row['id']) or not integer(row['parent_id'])
            or type(row['device']) is not str or __import__('re').fullmatch('[0-9]{1,20}:[0-9]{1,20}',row['device']) is None
            or any(not reader.digest(row[k]) for k in fields-{'id','parent_id','device','read_only'}) or type(row['read_only']) is not bool):
        raise ValueError('SGLANG_INSTALLATION_MOUNT_UNVERIFIED')


def validate_packet(packet,config):
    reader.validate_input(config)
    fields={'schema','version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind',
        'started_ns','finished_ns','actor_before','actor_after','mount_namespace','mountinfo_sha256','roots','distributions',
        'source_files','pth_files','gaps','omitted_distribution_details','inventory_complete','metadata_approval_match',
        'actual_loaded_modules_verified','all_installed_content_verified','image_approval_verified','producer_authenticated','whole_scope_complete'}
    if (type(packet) is not dict or set(packet)!=fields or packet['schema']!='guard-sglang-installation-observation/1'
            or any(packet[k]!=config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind'))
            or any(not integer(packet[k]) for k in ('started_ns','finished_ns','omitted_distribution_details'))
            or packet['started_ns']>packet['finished_ns'] or type(packet['gaps']) is not list
            or any(type(v) is not str or v not in GAPS for v in packet['gaps']) or packet['gaps']!=sorted(set(packet['gaps']))
            or type(packet['inventory_complete']) is not bool or type(packet['metadata_approval_match']) is not bool
            or packet['inventory_complete']!=not_gaps(packet)
            or packet['omitted_distribution_details'] and 'OUTPUT_BYTE_BOUND_REACHED' not in packet['gaps']
            or any(packet[k] is not False for k in ('actual_loaded_modules_verified','all_installed_content_verified',
                'image_approval_verified','producer_authenticated','whole_scope_complete'))):
        raise ValueError('SGLANG_INSTALLATION_PACKET_UNVERIFIED')
    for k in ('actor_before','actor_after'):
        if packet[k] is not None and not process_observation._context(packet[k]):raise ValueError('SGLANG_INSTALLATION_ACTOR_UNVERIFIED')
    if packet['mount_namespace'] is not None and not integer(packet['mount_namespace']):raise ValueError('SGLANG_INSTALLATION_NAMESPACE_UNVERIFIED')
    if packet['mountinfo_sha256'] is not None and not reader.digest(packet['mountinfo_sha256']):raise ValueError('SGLANG_INSTALLATION_MOUNT_UNVERIFIED')
    if any(type(packet[k]) is not list or len(packet[k])>limit for k,limit in
            (('roots',8),('distributions',1024),('source_files',64),('pth_files',64))):raise ValueError('SGLANG_INSTALLATION_RECORD_BOUND')
    roots={r['id']:r for r in config['roots']};seen=set()
    for row in packet['roots']:
        if (type(row) is not dict or set(row)!={'id','identity','mount','descendant_mounts','metadata'}
                or type(row['id']) is not str or row['id'] not in roots or row['id'] in seen
                or type(row['metadata']) is not bool or row['metadata']!=roots[row['id']]['metadata']
                or type(row['identity']) is not list or len(row['identity'])!=9 or any(not integer(v) for v in row['identity'])
                or not stat.S_ISDIR(row['identity'][2]) or type(row['descendant_mounts']) is not list or len(row['descendant_mounts'])>128):
            raise ValueError('SGLANG_INSTALLATION_ROOT_UNVERIFIED')
        seen.add(row['id']);_mount(row['mount'])
        for descendant in row['descendant_mounts']:_mount(descendant)
    if packet['inventory_complete'] and seen!=set(roots):raise ValueError('SGLANG_INSTALLATION_ROOT_COVERAGE_UNVERIFIED')
    packages={}
    for row in packet['distributions']:
        keys={'root','directory_sha256','name','version','files','dependencies','entry_points','mount'}
        if (type(row) is not dict or set(row)!=keys or type(row['root']) is not str or row['root'] not in roots
                or not roots[row['root']]['metadata'] or not reader.digest(row['directory_sha256']) or not reader.name(row['name'])
                or reader.normalized(row['name'])!=row['name'] or type(row['version']) is not str
                or __import__('re').fullmatch('[A-Za-z0-9.+!_-]{1,128}',row['version']) is None
                or type(row['files']) is not dict or set(row['files'])!=set(reader.METADATA_FILES)
                or any(type(row[k]) is not list or len(row[k])>256 for k in ('dependencies','entry_points'))):
            raise ValueError('SGLANG_INSTALLATION_DISTRIBUTION_UNVERIFIED')
        packages.setdefault(row['name'],[]).append(row)
        for value in row['files'].values():
            if value is not None:_file(value)
        for dependency in row['dependencies']:
            if (type(dependency) is not dict or set(dependency)!={'name','requirement_sha256'}
                    or dependency['name'] is not None and not reader.name(dependency['name'])
                    or not reader.digest(dependency['requirement_sha256'])):raise ValueError('SGLANG_INSTALLATION_DEPENDENCY_UNVERIFIED')
        for entry in row['entry_points']:
            if (type(entry) is not dict or set(entry)!={'group_sha256','name_sha256','value_sha256'}
                    or any(not reader.digest(v) for v in entry.values())):raise ValueError('SGLANG_INSTALLATION_ENTRY_UNVERIFIED')
        _mount(row['mount'])
    for section in ('source_files','pth_files'):
        seen=set()
        for row in packet[section]:
            extras={'root','relative_sha256','mount','approved_digest_matches'} if section=='source_files' else {'root','relative_sha256','executable_import_line_present','path_or_import_application_verified'}
            if (type(row) is not dict or set(row)!=extras|{'bytes','sha256','identity','group_or_other_writable'}
                    or type(row['root']) is not str or row['root'] not in roots or not reader.digest(row['relative_sha256'])
                    or (row['root'],row['relative_sha256']) in seen):raise ValueError('SGLANG_INSTALLATION_SOURCE_UNVERIFIED')
            seen.add((row['root'],row['relative_sha256']));_file({k:row[k] for k in ('bytes','sha256','identity','group_or_other_writable')})
            if section=='source_files':
                _mount(row['mount'])
                selected=[s for s in config['source_files'] if s['root']==row['root'] and reader.sha(s['relative'].encode())==row['relative_sha256']]
                if len(selected)!=1 or type(row['approved_digest_matches']) is not bool or row['approved_digest_matches']!=(row['sha256']==selected[0]['sha256']):
                    raise ValueError('SGLANG_INSTALLATION_SOURCE_APPROVAL_UNVERIFIED')
            elif type(row['executable_import_line_present']) is not bool or row['path_or_import_application_verified'] is not False:
                raise ValueError('SGLANG_INSTALLATION_PTH_UNVERIFIED')
    expected=bool(packet['inventory_complete'] and packages and set(packages)==set(config['approved_distributions'])
        and all(len(packages[k])==1 and packages[k][0]['version']==v['version'] and
            {n:r['sha256'] if r else None for n,r in packages[k][0]['files'].items()}==v['files'] for k,v in config['approved_distributions'].items()))
    if packet['metadata_approval_match']!=expected:raise ValueError('SGLANG_INSTALLATION_APPROVAL_UNVERIFIED')
    if packet['inventory_complete'] and (packet['actor_before']!=config['expected_context'] or packet['actor_after']!=config['expected_context']
            or packet['mount_namespace']!=config['expected_mount_namespace'] or packet['mountinfo_sha256'] is None
            or len(packet['source_files'])!=len(config['source_files']) or any(len(v)!=1 for v in packages.values())):
        raise ValueError('SGLANG_INSTALLATION_COVERAGE_UNVERIFIED')


def not_gaps(packet):return not packet['gaps'] and not packet['omitted_distribution_details']


def project_installation(envelope,*,config,launch_argv_sha256):
    fields={'source_before_sha256','source_after_sha256','process_source_before_sha256','process_source_after_sha256',
        'stdin_sha256','binding_before_sha256','binding_after_sha256','packet','transport_report'}
    if (not reader.digest(launch_argv_sha256) or type(envelope) is not dict or set(envelope)!=fields
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or any(envelope[k]!=reader.PROCESS_SHA256 for k in ('process_source_before_sha256','process_source_after_sha256'))
            or envelope['stdin_sha256']!=reader.sha(canonical(config))):raise ValueError('SGLANG_INSTALLATION_ENVELOPE_UNVERIFIED')
    packet=envelope['packet'];validate_packet(packet,config);report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_INSTALLATION_TRANSPORT_UNVERIFIED')
    gaps=list(packet['gaps'])
    if not packet['inventory_complete']:gaps.append('installation_inventory_incomplete')
    if any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):gaps.append('installation_target_binding_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:gaps.append('installation_final_transport_or_cleanup_unverified')
    entries={};mounts={}
    def add(target,key,value):
        identity=reader.sha(canonical(key));content=reader.sha(canonical(value))
        if identity in target:
            gaps.append('installation_comparison_identity_ambiguous');return
        target[identity]=content
    def mount_content(value):return {k:v for k,v in value.items() if k not in ('id','parent_id','device')}
    for row in packet['distributions']:
        add(entries,['distribution',row['root'],row['name']],{'version':row['version'],
            'files':{n:r['sha256'] if r else None for n,r in row['files'].items()},'dependencies':row['dependencies'],'entry_points':row['entry_points']})
    for row in packet['source_files']:
        add(entries,['source',row['root'],row['relative_sha256']],row['sha256'])
        add(mounts,['source',row['root'],row['relative_sha256']],mount_content(row['mount']))
    for row in packet['pth_files']:add(entries,['pth',row['root'],row['relative_sha256']],{'sha256':row['sha256'],'executable_import_line_present':row['executable_import_line_present']})
    for row in packet['roots']:
        selected_root=next(root for root in config['roots'] if root['id']==row['id'])
        add(mounts,['root',row['id']],{**mount_content(row['mount']),
            'selected_root_path_sha256':reader.sha(selected_root['path'].encode('utf-8'))})
        for descendant in row['descendant_mounts']:add(mounts,['descendant',row['id'],descendant['point_sha256']],mount_content(descendant))
    if not entries:gaps.append('installation_package_or_source_records_missing')
    comparison={'schema':'guard-sglang-sup04-installation/1','version':config['version'],'kind':'observed',
        'launch_argv_sha256':launch_argv_sha256,'package_entries':entries,'mount_entries':mounts}
    return {'schema':'guard-sglang-bound-installation-candidate/1','packet':deepcopy(packet),
        'packet_sha256':reader.sha(canonical(packet)),'collection_usable':not gaps,'collection_gaps':sorted(set(gaps)),
        'comparison':comparison if not gaps else None,'comparison_sha256':reader.sha(canonical(comparison)) if not gaps else None,
        'data_scope':'EXAMPLE' if config['input_kind']=='EXAMPLE' else 'unqualified_field_candidate',
        'metadata_approval_match':packet['metadata_approval_match'],'actual_loaded_modules_verified':False,
        'all_installed_content_verified':False,'image_approval_verified':False,'producer_authenticated':False,'whole_scope_complete':False}
