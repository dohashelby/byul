"""Prepare explicit file reads from independently pinned wheel RECORD bytes.

RECORD is a declaration, not a hash of the current installed bytes. Only Main
can authenticate its approved-image origin; B24/B28 do the actual file reads.
"""
import base64
import binascii
import csv
import io
import re
from collections import Counter
from . import artifact_observation as reader, artifacts, native_scope


def _relative(value):
    return (type(value) is str and 0<len(value)<=1024 and not value.startswith('/')
        and '\\' not in value and '\0' not in value
        and not any(part in ('','.','..') for part in value.split('/')))


def _declared_digest(value):
    if type(value) is not str or not value.startswith('sha256='):return None
    encoded=value[7:]
    try:raw=base64.b64decode(encoded+'='*((-len(encoded))%4),altchars=b'-_',validate=True)
    except (ValueError,binascii.Error):return None
    if len(raw)!=32 or base64.urlsafe_b64encode(raw).decode().rstrip('=')!=encoded:return None
    return raw.hex()


def prepare_record_selection(config,approved_record_raw):
    keys={'schema','version','image_proof_sha256','root_id','root_path','installation_relative',
        'record_relative','approved_record_sha256','selected_relatives','role_overrides'}
    if (type(config) is not dict or set(config)!=keys or config['schema']!='guard-sglang-record-selection-input/1'
            or type(config['version']) is not str or config['version'] not in ('0.5.22','0.5.23')
            or not reader.digest(config['image_proof_sha256']) or not reader.digest(config['approved_record_sha256'])
            or type(config['root_id']) is not str or type(config['root_path']) is not str
            or not _relative(config['installation_relative']) or not _relative(config['record_relative'])
            or type(config['selected_relatives']) is not list or not 1<=len(config['selected_relatives'])<=8192
            or any(not _relative(item) for item in config['selected_relatives'])
            or len(set(config['selected_relatives']))!=len(config['selected_relatives'])
            or type(config['role_overrides']) is not dict or set(config['role_overrides'])-set(config['selected_relatives'])):
        raise ValueError('SGLANG_RECORD_SELECTION_INPUT_UNVERIFIED')
    if (type(approved_record_raw) is not bytes or not 0<len(approved_record_raw)<=2097152
            or reader.sha(approved_record_raw)!=config['approved_record_sha256']):
        raise ValueError('SGLANG_RECORD_SELECTION_RAW_UNVERIFIED')
    # Reuse the actual collector's root/role restrictions rather than invent a
    # more permissive path reader or resolving links/parent paths here.
    template={'root':config['root_id'],'relative':config['record_relative'],'role':'source',
        'sha256':config['approved_record_sha256'],'max_bytes':len(approved_record_raw),'require_executable_mapping':False}
    dummy={'schema':'guard-sglang-selected-artifact-input/1','version':config['version'],
        **{key:'a'*64 for key in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256')},
        'input_kind':'EXAMPLE','expected_context':{},'expected_mount_namespace':1,
        'roots':{config['root_id']:config['root_path']},'total_file_bytes':2097152,'artifacts':[template]}
    reader.validate_input(dummy)
    for role in config['role_overrides'].values():
        if type(role) is not str or role not in ('entrypoint','source','native_dependency','path_configuration'):
            raise ValueError('SGLANG_RECORD_SELECTION_ROLE_UNVERIFIED')
    try:
        text=approved_record_raw.decode('utf-8')
        if '\0' in text:raise ValueError
        rows=list(csv.reader(io.StringIO(text,newline=''),strict=True))
    except (UnicodeError,csv.Error,ValueError):
        raise ValueError('SGLANG_RECORD_SELECTION_CSV_UNVERIFIED') from None
    if not 1<=len(rows)<=65536 or any(len(row)!=3 or any(len(value)>2048 for value in row) for row in rows):
        raise ValueError('SGLANG_RECORD_SELECTION_ROW_BOUND_OR_SHAPE')
    counts=Counter(row[0] for row in rows);by_name={row[0]:row for row in rows}
    selected=[];missing=[];declarations=[]
    for name in config['selected_relatives']:
        reason=None;row=by_name.get(name);path=config['installation_relative']+'/'+name
        own_record=path==config['record_relative']
        if row is None:reason='selected_file_not_declared_in_pinned_record'
        elif counts[name]!=1:reason='selected_record_path_ambiguous'
        else:
            digest=_declared_digest(row[1]);size=int(row[2]) if row[2].isascii() and row[2].isdigit() else None
            if own_record and row[1]==row[2]=='':digest=config['approved_record_sha256'];size=len(approved_record_raw)
            if digest is None:reason='selected_record_sha256_unavailable'
            elif size is None:reason='selected_record_size_unavailable'
            elif size>1073741824:reason='selected_record_file_exceeds_fixed_reader_bound'
        if reason:
            missing.append({'relative_sha256':reader.sha(name.encode()),'reason':reason});continue
        role=config['role_overrides'].get(name)
        if role is None:
            role='native_dependency' if re.search(r'\.so(?:\.[0-9]+)*$',name) is not None else 'path_configuration' if name.endswith('.pth') else 'source'
        item={'root':config['root_id'],'relative':path,'role':role,'sha256':digest,
            'max_bytes':max(1,size),'require_executable_mapping':False}
        reader.validate_input({**dummy,'artifacts':[item]})
        selected.append(item);declarations.append({'relative_sha256':reader.sha(name.encode()),'declared_bytes':size,
            'digest_basis':'pinned_record_file_bytes' if own_record and row[1]==row[2]=='' else 'independent_record_declaration',
            'selected_role_is_path_or_override_hint':True})
    approval={'schema':'guard-sglang-approved-artifact-selection/1','version':config['version'],
        'image_proof_sha256':config['image_proof_sha256'],'roots':{config['root_id']:config['root_path']},'artifacts':selected}
    raw=artifacts.canonical(approval)
    if len(raw)>2097152:raise ValueError('SGLANG_RECORD_SELECTION_APPROVAL_BYTE_BOUND')
    return {'schema':'guard-sglang-record-artifact-preparation/1','approved_record_sha256':config['approved_record_sha256'],
        'selected_record_paths':len(config['selected_relatives']),'artifacts':selected,'declarations':declarations,
        'missing':missing,'record_declared_selection_ready':not missing,'approved_selection':approval,
        'approved_selection_utf8':raw.decode('utf-8') if selected else None,'approved_selection_sha256':reader.sha(raw) if selected else None,
        'approved_record_origin_authenticated':False,'actual_approved_image_file_bytes_verified':False,
        'current_installed_file_bytes_verified':False,'active_dependency_use_verified':False,
        'policy_enforcement_verified':False,'whole_scope_complete':False}


def review_record_selection(config,approved_record_raw,*,probe_envelope,probe_config,batch_total_file_bytes,collections):
    preparation=prepare_record_selection(config,approved_record_raw)
    reader.validate_input(probe_config)
    if probe_config['version']!=config['version'] or probe_config['image_proof_sha256']!=config['image_proof_sha256']:
        raise ValueError('SGLANG_RECORD_SELECTION_PROBE_SCOPE_UNVERIFIED')
    result={'schema':'guard-sglang-record-file-comparison/1','preparation':preparation,'native_scope_review':None,
        'file_observations':[],'byte_or_size_deviations':[],'missing':[],
        'distinct_selected_file_observation_count':0,'distinct_deviating_file_count':0,'data_scope':probe_config['input_kind'],
        'declared_selected_file_comparison_complete':False,'selected_actual_bytes_and_sizes_match_record':False,
        'approved_record_origin_authenticated':False,'actual_approved_image_file_bytes_verified':False,
        'actual_policy_violation_verified':False,'whole_scope_complete':False}
    if not preparation['record_declared_selection_ready']:result['missing'].append('record_declared_selection_incomplete')
    if not preparation['artifacts']:return result
    scope=native_scope.review_native_scope(probe_envelope,probe_config=probe_config,
        approved_raw=preparation['approved_selection_utf8'].encode('utf-8'),approved_sha256=preparation['approved_selection_sha256'],
        batch_total_file_bytes=batch_total_file_bytes,collections=collections,collection_scope='approved_selection')
    result['native_scope_review']=scope
    selected={reader.sha((config['root_path']+'/'+item['relative']).encode()):(item,declaration)
        for item,declaration in zip(preparation['artifacts'],preparation['declarations'])}
    probe=artifacts.project_artifacts(probe_envelope,config=probe_config)
    sources=[(probe_config,probe)]
    # Native scope review preserves the exact supplied/planned order.
    sources.extend((item['config'],fact) for item,fact in zip(collections,scope['collections']))
    observations,deviations,seen,changed=_record_file_observations(selected,sources)
    result['file_observations']=observations;result['byte_or_size_deviations']=deviations
    if changed:result['missing'].extend(changed)
    if seen!=set(selected):result['missing'].append('record_selected_actual_file_unobserved')
    # Unknown OTHER native paths are preserved in native_scope_review, not
    # mislabeled as absent bytes for this explicitly selected finite list.
    result['missing'].extend(gap for gap in scope['missing'] if gap!='native_scope_selection_incomplete')
    result['missing']=sorted(set(result['missing']))
    result['distinct_selected_file_observation_count']=len(seen)
    result['distinct_deviating_file_count']=len({row['selected_path_sha256'] for row in result['byte_or_size_deviations']})
    result['declared_selected_file_comparison_complete']=not result['missing']
    result['selected_actual_bytes_and_sizes_match_record']=not result['missing'] and not result['byte_or_size_deviations']
    return result


def _record_file_observations(selected,sources):
    """Common B-only comparison, after the exact existing collector gates."""
    seen=set();identities={};observations=[];deviations=[];changed=[]
    for source_config,fact in sources:
        if not fact['collection_usable']:continue
        for chosen,row in zip(source_config['artifacts'],fact['packet']['artifacts']):
            path_hash=reader.sha((source_config['roots'][chosen['root']]+'/'+chosen['relative']).encode())
            if path_hash not in selected or row['file'] is None:continue
            item,declaration=selected[path_hash];file=row['file'];seen.add(path_hash)
            identity=(tuple(file['identity']),file['sha256'])
            if path_hash in identities and identities[path_hash]!=identity:
                changed.append('record_selected_file_identity_or_bytes_changed_between_reads')
            identities[path_hash]=identity
            observed={'selected_path_sha256':path_hash,'packet_sha256':fact['packet_sha256'],
                'context':fact['packet']['actor_before'],
                'observation_started_ns':fact['packet']['started_ns'],'observation_finished_ns':fact['packet']['finished_ns'],
                'observed_file_identity':file['identity'],'actual_complete_file_sha256':file['sha256'],
                'actual_bytes_hashed':file['bytes_hashed'],'record_declared_sha256':item['sha256'],
                'record_declared_bytes':declaration['declared_bytes'],
                'complete_file_digest_matches_record':file['sha256']==item['sha256'],
                'actual_size_matches_record':file['bytes_hashed']==declaration['declared_bytes']}
            observations.append(observed)
            if not observed['complete_file_digest_matches_record'] or not observed['actual_size_matches_record']:
                deviations.append(observed)
    return observations,deviations,seen,changed
