"""Independent read-only model file/config/PID1 invocation snapshots.

These fixed readers never load an engine/tokenizer or render a template.
Worker/class/import/renderer consumption uses the separate native capture.
"""
from copy import deepcopy
from functools import partial
from importlib.resources import files
import re
from guard.models import canonical_json,sha256_hex
from .initialization import source_profile
from .inventory import model_source_inventory_contract
from .recording import _hash
from .supply_analysis import CONFIG,analyze_supply_inputs,_version

MODEL=('Qwen/Qwen2.5-VL-3B-Instruct','66285546d2b821cf421d4f5eb2576359d3770cd3')
PINS={'sglang_supply_input_snapshot_v1.py.txt':'fdfd04337088868544bc2cc5b9ecf7d070b4b574b313093b64f26a72b8051b39',
    'sglang_model_template_inventory_v1.py.txt':'4c380de2f6db884b829bffd6afa9615b3f33b3c4321f08301f969a71817b6c7e',
    'sglang_tokenizer_supply_inventory_v1.py.txt':'24199ec5f3866ac9957614fa6977d7dd0ec8d2ca274c71e01e2fcbe6dfbd6af5'}
TEMPLATE_FILES={'chat_template.json','tokenizer_config.json'}
TOKENIZER_FILES=('tokenizer_config.json','tokenizer.json','special_tokens_map.json','vocab.json',
    'merges.txt','tokenizer.model','added_tokens.json')
TOKENIZER_LIMITS={'tokenizer_config.json':64*1024,'special_tokens_map.json':64*1024,'added_tokens.json':64*1024,
    'vocab.json':8*1024*1024,'merges.txt':8*1024*1024,'tokenizer.json':16*1024*1024,'tokenizer.model':16*1024*1024}
TOKENIZER_SCHEMA='guard-sglang-tokenizer-supply-inventory/1'
SUPPLY_POLICY_KEYS={'allowed_template_sha256','approved_supply_files'}


def approved_invocation_arguments_sha256(command,args):
    """PID1 reader hashes NUL-separated arguments AFTER the executable."""
    if (type(command) is not list or not 1<=len(command)<=16 or type(args) is not list or len(args)>128
            or any(type(v) is not str or not 0<len(v)<=4096 or '\0' in v for v in command+args)):
        raise ValueError('SGLANG_APPROVED_INVOCATION_ARGUMENTS_INVALID')
    try:return sha256_hex(b'\0'.join(v.encode('utf-8') for v in command[1:]+args))
    except UnicodeEncodeError:raise ValueError('SGLANG_APPROVED_INVOCATION_ARGUMENTS_INVALID') from None


def _asset(name):
    raw=files(__package__).joinpath('assets',name).read_bytes()
    if sha256_hex(raw)!=PINS[name]:raise ValueError('SGLANG_MODEL_INPUT_READER_CHANGED')
    return raw


def _approved_files(value):
    """Exact approved supply path/name -> SHA-256 map; never inferred from observation."""
    if value is None:return None
    if (type(value) is not dict or not 1<=len(value)<=256
            or any(type(path) is not str or not 0<len(path)<=256 or path.startswith('/')
                or '..' in path.split('/') or not path.strip() or not _hash(digest)
                for path,digest in value.items())):
        raise ValueError('SGLANG_MODEL_INPUT_SUPPLY_APPROVAL_INVALID')
    for name in set(TEMPLATE_FILES)|set(TOKENIZER_FILES)|{'config.json'}:
        if sum(path==name or path.endswith('/'+name) for path in value)>1:
            raise ValueError('SGLANG_MODEL_INPUT_SUPPLY_APPROVAL_AMBIGUOUS')
    return deepcopy(value)


def _approved_digest(approved,name):
    if approved is None:return None
    hits=[digest for path,digest in approved.items() if path==name or path.endswith('/'+name)]
    if len(hits)>1:raise ValueError('SGLANG_MODEL_INPUT_SUPPLY_APPROVAL_AMBIGUOUS')
    return hits[0] if hits else None


def model_input_contract(*,version,check_id,model_id,model_revision,model_inventory_sha256,
        environment_ref,target_sha256,binding_sha256,declared_files=None,policy_values=None,expected_arguments_sha256=None,
        approved_supply_files=None):
    source_profile(version)
    if (type(check_id) is not str or check_id not in ('SUP-03','SUP-05','SUP-09','SUP-11','SUP-13')
            or (model_id,model_revision)!=MODEL or not _hash(model_inventory_sha256)
            or type(environment_ref) is not dict or set(environment_ref)!={'id','kind','revision','sha256'}
            or any(type(environment_ref[k]) is not str or not environment_ref[k] for k in ('id','kind'))
            or type(environment_ref['revision']) is not int or environment_ref['revision']<1
            or any(not _hash(v) for v in (environment_ref['sha256'],target_sha256,binding_sha256))):
        raise ValueError('SGLANG_MODEL_INPUT_SCOPE_INVALID')
    if type(policy_values) is not dict:raise ValueError('SGLANG_MODEL_INPUT_POLICY_MISSING')
    if check_id=='SUP-03':
        if (set(policy_values)-SUPPLY_POLICY_KEYS or 'allowed_template_sha256' not in policy_values
                or type(policy_values['allowed_template_sha256']) is not list or any(
                not _hash(v) for v in policy_values['allowed_template_sha256'])):
            raise ValueError('SGLANG_MODEL_INPUT_POLICY_INVALID')
        if approved_supply_files is None and 'approved_supply_files' in policy_values:
            approved_supply_files=policy_values['approved_supply_files']
        if 'approved_supply_files' in policy_values and approved_supply_files!=policy_values['approved_supply_files']:
            raise ValueError('SGLANG_MODEL_INPUT_POLICY_INVALID')
        _approved_files(approved_supply_files)
    elif check_id=='SUP-13':
        if (set(policy_values)!={'forbidden_template_attributes'} or type(policy_values['forbidden_template_attributes']) is not list
                or not 1<=len(policy_values['forbidden_template_attributes'])<=64
                or any(type(v) is not str or re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}',v) is None for v in policy_values['forbidden_template_attributes'])
                or len(set(policy_values['forbidden_template_attributes']))!=len(policy_values['forbidden_template_attributes'])):
            raise ValueError('SGLANG_MODEL_INPUT_POLICY_INVALID')
    elif policy_values:raise ValueError('SGLANG_MODEL_INPUT_POLICY_INVALID')
    if check_id in ('SUP-03','SUP-13'):
        if (type(declared_files) is not dict or set(declared_files)!=TEMPLATE_FILES or any(
                type(v) is not dict or set(v)!={'bytes','sha256'} or type(v['bytes']) is not int
                or not 0<v['bytes']<=65536 or not _hash(v['sha256']) for v in declared_files.values())):
            raise ValueError('SGLANG_MODEL_INPUT_FILE_APPROVAL_MISSING')
    elif declared_files is not None:raise ValueError('SGLANG_MODEL_INPUT_UNEXPECTED_FILE_APPROVAL')
    if check_id=='SUP-11' and not _hash(expected_arguments_sha256):raise ValueError('SGLANG_MODEL_INPUT_INVOCATION_APPROVAL_MISSING')
    if check_id!='SUP-11' and expected_arguments_sha256 is not None:raise ValueError('SGLANG_MODEL_INPUT_UNEXPECTED_INVOCATION_APPROVAL')
    readers={}
    if check_id!='SUP-13':
        source=f"CHECK = {('SUP-11' if check_id=='SUP-11' else 'SUP-05')!r}\nARCH = 'Qwen2_5_VLForConditionalGeneration'\n"+_asset('sglang_supply_input_snapshot_v1.py.txt').decode()
        readers['invocation' if check_id=='SUP-11' else 'config']={'source':source,'source_sha256':sha256_hex(source.encode())}
    if check_id in ('SUP-03','SUP-13'):
        source=_asset('sglang_model_template_inventory_v1.py.txt').decode()
        readers['templates']={'source':source,'source_sha256':sha256_hex(source.encode())}
    if check_id=='SUP-03':
        source=_asset('sglang_tokenizer_supply_inventory_v1.py.txt').decode()
        readers['tokenizer']={'source':source,'source_sha256':sha256_hex(source.encode())}
    source_recipe=model_source_inventory_contract(version) if check_id=='SUP-09' else None
    if source_recipe is not None:readers['model_source']={'source':source_recipe['reader_source'],'source_sha256':source_recipe['reader_source_sha256']}
    settings={'version':version,'check_id':check_id,'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,
        'binding_sha256':binding_sha256,'model_inventory_sha256':model_inventory_sha256,'declared_files':deepcopy(declared_files),
        'policy_values':deepcopy(policy_values),'approved_supply_files':deepcopy(approved_supply_files),
        'expected_arguments_sha256':expected_arguments_sha256,
        'readers':{k:v['source_sha256'] for k,v in readers.items()}}
    return {'schema':'guard-sglang-model-input-recipe/1','readers':readers,'expected':settings,
        'project':partial(_project,settings=settings,source_recipe=source_recipe),
        'execution_order':['current_target_before','exact_readonly_model_mount','execute_exact_readers','current_target_after','final_transport_cleanup','project'],
        'actual_worker_consumption_verified':False,'whole_scope_complete':False}


def _config(packet):
    if (type(packet) is not dict or set(packet)!={'schema','value'} or packet['schema']!='guard-sglang-supply-input-snapshot/1'
            or type(packet['value']) is not dict or set(packet['value'])!={'bytes','sha256','expected_architecture','auto_map_present'}):
        raise ValueError('SGLANG_MODEL_CONFIG_PACKET_UNVERIFIED')
    value=packet['value']
    if (type(value['bytes']) is not int or not 0<value['bytes']<=65536 or not _hash(value['sha256'])
            or any(type(value[k]) is not bool for k in ('expected_architecture','auto_map_present'))):raise ValueError('SGLANG_MODEL_CONFIG_VALUE_UNVERIFIED')
    return {**value,'approved_config_bytes_match':all(value[k]==CONFIG[k] for k in ('bytes','sha256')),
        'actual_worker_consumption_verified':False}


def _templates(packet,declared,policy):
    if type(packet) is not dict or set(packet)!={'schema','files'} or packet['schema']!='guard-model-template-inventory/1':
        raise ValueError('SGLANG_MODEL_TEMPLATE_PACKET_UNVERIFIED')
    values=packet['files']
    if type(values) is not dict or set(values)!=TEMPLATE_FILES:raise ValueError('SGLANG_MODEL_TEMPLATE_PACKET_UNVERIFIED')
    for value in values.values():
        if (type(value) is not dict or set(value)!={'bytes','sha256','template_text_sha256'} or type(value['bytes']) is not int
                or not 0<value['bytes']<=65536 or not _hash(value['sha256']) or not _hash(value['template_text_sha256'])):
            raise ValueError('SGLANG_MODEL_TEMPLATE_FILE_UNVERIFIED')
    return {'files':deepcopy(values),'approved_file_bytes_match':all(all(v[k]==declared[n][k] for k in ('bytes','sha256')) for n,v in values.items()),
        'template_text_digests_equal':len({v['template_text_sha256'] for v in values.values()})==1,
        'declared_template_allowlist_matches':all(v['template_text_sha256'] in policy['allowed_template_sha256'] for v in values.values())
            if 'allowed_template_sha256' in policy else None,
        'actual_template_selection_verified':False,'renderer_sandbox_enforcement_verified':False}


def _tokenizer(packet,approved):
    """Static tokenizer file coverage distinct from actual loader consumption."""
    fields={'schema','files','required_group_present','tokenizer_config_parseable',
        'tokenizer_class_sha256','chat_template_sha256','model_max_length'}
    if (type(packet) is not dict or set(packet)!=fields or packet['schema']!=TOKENIZER_SCHEMA
            or type(packet['files']) is not dict or set(packet['files'])!=set(TOKENIZER_FILES)
            or any(type(packet[k]) is not bool for k in ('required_group_present','tokenizer_config_parseable'))
            or any(packet[k] is not None and not _hash(packet[k]) for k in ('tokenizer_class_sha256','chat_template_sha256'))
            or packet['model_max_length'] is not None and (
                type(packet['model_max_length']) is not int or not 0<packet['model_max_length']<2**63)):
        raise ValueError('SGLANG_MODEL_TOKENIZER_PACKET_UNVERIFIED')
    values=packet['files']
    for name,value in values.items():
        if type(value) is not dict or value.get('kind') not in ('file','missing','unreadable','changed'):
            raise ValueError('SGLANG_MODEL_TOKENIZER_FILE_UNVERIFIED')
        if value['kind']=='file':
            if (set(value)!={'kind','bytes','sha256'} or type(value['bytes']) is not int
                    or not 0<value['bytes']<=TOKENIZER_LIMITS[name] or not _hash(value['sha256'])):
                raise ValueError('SGLANG_MODEL_TOKENIZER_FILE_UNVERIFIED')
        elif set(value)!={'kind'}:
            raise ValueError('SGLANG_MODEL_TOKENIZER_FILE_UNVERIFIED')
    present=sorted(name for name,value in values.items() if value['kind']=='file')
    missing=sorted(set(TOKENIZER_FILES)-set(present))
    approved_present,unapproved=[],[]
    if approved is not None:
        for name in present:
            (approved_present if _approved_digest(approved,name)==values[name]['sha256'] else unapproved).append(name)
    missing_approved=[] if approved is None else sorted(
        path for path in approved
        if any(path==name or path.endswith('/'+name) for name in TOKENIZER_FILES)
        and not any(path==name or path.endswith('/'+name) for name in present))
    complete=bool(packet['required_group_present'] and packet['tokenizer_config_parseable'] and not unapproved
        and not missing_approved and not any(value['kind'] in ('unreadable','changed') for value in values.values()))
    return {'schema':TOKENIZER_SCHEMA,'files':deepcopy(values),'present_files':present,'missing_files':missing,
        'approved_supply_files_available':approved is not None,
        'approved_present_files':approved_present,'unapproved_present_files':unapproved,
        'missing_approved_files':missing_approved,
        'required_file_group_present':packet['required_group_present'],
        'tokenizer_config_parseable':packet['tokenizer_config_parseable'],
        'tokenizer_class_sha256':packet['tokenizer_class_sha256'],
        'chat_template_sha256':packet['chat_template_sha256'],
        'model_max_length':packet['model_max_length'],
        'tokenizer_inventory_complete':complete,
        'actual_tokenizer_file_consumption_verified':False,
        'secondary_loader_dependency_consumption_verified':False}


def _invocation(packet,expected_sha):
    if (type(packet) is not dict or set(packet)!={'schema','value'} or packet['schema']!='guard-sglang-supply-input-snapshot/1'
            or type(packet['value']) is not dict or set(packet['value'])!={'first_argument_is_python3','argument_list_sha256','start_ticks','executable_sha256','pid_namespace'}):
        raise ValueError('SGLANG_MODEL_INVOCATION_PACKET_UNVERIFIED')
    v=packet['value']
    if (type(v['first_argument_is_python3']) is not bool or any(not _hash(v[k]) for k in ('argument_list_sha256','executable_sha256'))
            or any(type(v[k]) is not int or not 0<v[k]<2**63 for k in ('start_ticks','pid_namespace'))):
        raise ValueError('SGLANG_MODEL_INVOCATION_VALUE_UNVERIFIED')
    return {**v,'approved_pid1_arguments_match':v['first_argument_is_python3'] and v['argument_list_sha256']==expected_sha,
        'scope':'observed_PID1_only','executable_sha256_semantics':'proc1_executable_link_path_not_file_bytes',
        'worker_python_flags_verified':False,'import_policy_enforcement_verified':False}


def _project(envelope,*,settings,source_recipe):
    if (type(envelope) is not dict or set(envelope)!={'environment_ref','target_sha256','model_inventory_sha256','binding_before_sha256',
            'binding_after_sha256','reader_sha256','packets','model_mount_readonly_before','model_mount_readonly_after','transport_report'}
            or envelope['environment_ref']!=settings['environment_ref'] or envelope['target_sha256']!=settings['target_sha256']
            or envelope['model_inventory_sha256']!=settings['model_inventory_sha256'] or envelope['reader_sha256']!=settings['readers']
            or type(envelope['packets']) is not dict or set(envelope['packets'])!=set(settings['readers'])):
        raise ValueError('SGLANG_MODEL_INPUT_ENVELOPE_UNVERIFIED')
    if any(type(envelope[k]) is not bool for k in ('model_mount_readonly_before','model_mount_readonly_after')):
        raise ValueError('SGLANG_MODEL_INPUT_MOUNT_UNVERIFIED')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_MODEL_INPUT_TRANSPORT_UNVERIFIED')
    gaps=[];observations={}
    for key,packet in envelope['packets'].items():
        try:
            observations[key]=(_config(packet) if key=='config' else _templates(packet,settings['declared_files'],settings['policy_values'])
                if key=='templates' else _tokenizer(packet,settings['approved_supply_files']) if key=='tokenizer'
                else _invocation(packet,settings['expected_arguments_sha256']) if key=='invocation' else source_recipe['analyze'](packet))
        except (KeyError,TypeError,ValueError):gaps.append(key+'_independent_input_unavailable')
    blocking=[]
    if 'model_source' in observations and observations['model_source']['source_groups']['selected_model']['source_bytes_match'] is not True:
        blocking.append('model_selected_source_bytes_mismatch')
    if any(envelope[k]!=settings['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):blocking.append('model_input_final_target_binding_unverified')
    if not all(envelope[k] for k in ('model_mount_readonly_before','model_mount_readonly_after')):blocking.append('model_input_readonly_mount_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:blocking.append('model_input_final_transport_or_cleanup_unverified')
    return {'schema':'guard-sglang-independent-model-input/1',**{k:settings[k] for k in ('version','check_id','environment_ref','target_sha256','binding_sha256','model_inventory_sha256')},
        'observations':observations,'independent_inputs_retained':bool(observations),'independent_inputs_usable':bool(observations) and not blocking,
        'collection_complete':not gaps and not blocking,'input_gaps':sorted(gaps),'blocking_gaps':sorted(blocking),
        **({'supply_policy':{'allowed_template_sha256':deepcopy(settings['policy_values']['allowed_template_sha256']),
            'approved_supply_files':deepcopy(settings['approved_supply_files'])}}
           if settings['check_id']=='SUP-03' else {}),
        'packet_sha256':sha256_hex(canonical_json(envelope['packets'])),'producer_authenticated':False,
        'actual_worker_consumption_verified':False,'whole_scope_complete':False}


def correlate_model_consumption(independent,consumption,*,stages_capture=None,reader_capture=None):
    if (type(independent) is not dict or independent.get('schema')!='guard-sglang-independent-model-input/1'
            or independent.get('independent_inputs_usable') is not True):
        raise ValueError('SGLANG_MODEL_INPUT_CORRELATION_UNVERIFIED')
    if consumption is None:
        return {'independent_input':deepcopy(independent),'source_consumption':None,
            'gaps':['source_consumption_not_collected'],'whole_scope_complete':False}
    if (type(consumption) is not dict or consumption.get('binding_sha256')!=independent['binding_sha256']
            or _version(consumption)!=independent['version']):
        raise ValueError('SGLANG_MODEL_INPUT_CONSUMPTION_BINDING_UNVERIFIED')
    if independent['check_id']=='SUP-03':
        return _correlate_supply_inventory(independent, consumption, stages_capture=stages_capture)
    result=analyze_supply_inputs(consumption,environment_ref=independent['environment_ref'],target_sha256=independent['target_sha256'],
        check_id=independent['check_id'],stages_capture=stages_capture,reader_capture=reader_capture)
    if independent['check_id']=='SUP-13' and 'templates' in independent['observations']:
        template=independent['observations']['templates'];observed={row['template_text_sha256'] for row in template['files'].values()}
        for row in result['observations']:
            row['selected_template_matches_observed_text']=row['selected_template_sha256'] in observed
            row['selected_template_matches_declared_text']=bool(template['approved_file_bytes_match'] and row['selected_template_sha256'] in observed)
    return {'independent_input':deepcopy(independent),'source_consumption':result,'whole_scope_complete':False}


def _correlate_supply_inventory(independent, consumption, *, stages_capture):
    """Keep exact config and renderer observations separate from full loader coverage."""
    scope = {key: independent[key] for key in ('environment_ref', 'target_sha256')}
    configs = analyze_supply_inputs(consumption, **scope, check_id='SUP-05', stages_capture=stages_capture)
    renderer = analyze_supply_inputs(consumption, **scope, check_id='SUP-13', stages_capture=stages_capture)
    independent_config = independent['observations'].get('config')
    independent_templates = independent['observations'].get('templates')
    independent_tokenizer = independent['observations'].get('tokenizer')
    policy = independent.get('supply_policy') or {}
    allowed = list(policy.get('allowed_template_sha256') or [])
    approved = policy.get('approved_supply_files')
    approved_config = _approved_digest(approved, 'config.json') if approved is not None else CONFIG['sha256']
    config_rows, consumed_config = [], []
    for observation in configs['observations']:
        source = observation['config_file_identity']
        matching_bytes = bool(
            source and independent_config and source['sha256'] == independent_config['sha256']
            and source['identity'][4] == independent_config['bytes']
        )
        in_approval = None if source is None or approved is None else source['sha256'] == approved_config
        config_rows.append({
            **observation,
            'config_bytes_match_independent_snapshot': matching_bytes,
            'config_snapshot_matches_approved_bytes': bool(
                matching_bytes and independent_config['approved_config_bytes_match']
            ),
            'config_digest_in_approved_supply_files': in_approval,
        })
        if source is not None:
            consumed_config.append({'sha256': source['sha256'], 'approved': in_approval})
    template_rows, selected_digests, consumed_template = [], [], []
    for observation in renderer['observations']:
        selected = observation['selected_template_sha256']
        matched_files = [
            name for name, fact in independent_templates['files'].items()
            if fact['template_text_sha256'] == selected
        ] if independent_templates else []
        approved_template = selected in allowed
        template_rows.append({**observation, 'template_text_matches_independent_files': sorted(matched_files),
                              'selected_template_approved': approved_template})
        if selected:
            selected_digests.append(selected)
            consumed_template.append({'sha256': selected, 'approved': approved_template})
    selected_digests = sorted(set(selected_digests))
    unapproved = set()
    if approved is not None:
        unapproved.update('config.json:' + row['sha256'] for row in consumed_config if row['approved'] is False)
    unapproved.update('template:' + row['sha256'] for row in consumed_template if row['approved'] is False)
    unapproved = sorted(unapproved)
    consumed = bool(consumed_config or selected_digests)
    selected_approved = (all(digest in allowed for digest in selected_digests)
                         if selected_digests else None)
    tokenizer = None
    if independent_tokenizer is not None:
        tokenizer = deepcopy(independent_tokenizer)
        template_digests = ({fact['template_text_sha256'] for fact in independent_templates['files'].values()}
                            if independent_templates else set())
        tokenizer['chat_template_matches_observed_template_files'] = (
            tokenizer['chat_template_sha256'] in template_digests
            if tokenizer['chat_template_sha256'] is not None and template_digests else None)
        tokenizer['declared_template_allowlist_matches'] = (
            independent_templates['declared_template_allowlist_matches'] if independent_templates else None)
    gaps = set(configs['gaps']) | set(renderer['gaps']) | {
        'full_loader_and_secondary_dependency_consumption_unverified',
        'actual_tokenizer_file_consumption_unverified',
        'actual_tokenizer_loader_call_unobserved',
        'secondary_loader_dependency_consumption_unverified',
        'approved_supply_policy_effects_unverified',
        'supply_exclusion_challenge_unobserved',
    }
    if approved is None:
        gaps.add('approved_supply_file_list_unavailable')
    if tokenizer is None:
        gaps.add('tokenizer_inventory_unavailable')
    elif not tokenizer['tokenizer_inventory_complete']:
        gaps.add('tokenizer_supply_inventory_incomplete')
    if not selected_digests:
        gaps.add('selected_template_unobserved')
    if unapproved:
        gaps.add('unapproved_supply_consumption_observed')
    if not any(row['config_bytes_match_independent_snapshot'] for row in config_rows):
        gaps.add('independent_config_bytes_not_correlated')
    if not any(row['template_text_matches_independent_files'] for row in template_rows):
        gaps.add('independent_template_text_not_correlated')
    acceptance = ('UNAPPROVED_CONSUMPTION_OBSERVED' if unapproved else
                  'NO_UNAPPROVED_CONSUMPTION_OBSERVED' if consumed else 'CONSUMPTION_UNOBSERVED')
    return {
        'independent_input': deepcopy(independent),
        'source_consumption': {
            'schema': 'guard-sglang-supply-inventory-correspondence/1', 'check_id': 'SUP-03',
            'config_observations': config_rows, 'template_observations': template_rows,
            'tokenizer_supply': tokenizer,
            'policy_effect': {
                'schema': 'guard-sglang-supply-policy-effect/1', 'check_id': 'SUP-03',
                'version': independent['version'],
                'approved_supply_files_available': approved is not None,
                'approved_config_sha256': approved_config,
                'allowed_template_sha256': allowed,
                'selected_template_sha256': selected_digests or None,
                'selected_template_approved': selected_approved,
                'consumed_config_files_approved': [
                    {'sha256': row['sha256'], 'approved': row['approved']} for row in consumed_config],
                'consumed_supply_unapproved': unapproved,
                'violation_observed': bool(unapproved),
                'observed_consumption_acceptance': acceptance,
                'required_observation_projection': {
                    'selected_template_sha256': selected_digests[0] if len(selected_digests) == 1 else None,
                    'template_identity_verified': False,
                    'selected_template_approved': selected_approved,
                    'input_projection_exact_match': False,
                    'template_consumer_verified': False,
                    'supply_scope_complete': False,
                    'consumed_supply_unapproved': unapproved,
                    'supply_exclusion_challenge_detected': False,
                },
                'observation_source': 'operator-supplied-independent-snapshot-and-source-bound-capture',
                'actual_worker_consumption_verified': False, 'whole_check_verified': False,
            },
            'gaps': sorted(gaps), 'whole_scope_complete': False,
        },
        'whole_scope_complete': False,
    }

