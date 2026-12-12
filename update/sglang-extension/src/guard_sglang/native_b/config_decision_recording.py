"""Closed compressed child facts in the original bounded supply journal."""
import base64,json,zlib
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import config_decision,config_decision_observation as raw,config_import_observation as preflight
from .config_import_preflight import project_config_import_preflight
from .source_provenance import valid_snapshot

CAPSULE_FIELDS={'schema','probe_sha256','preflight_sha256','policy_sha256','status','packet_sha256','packet_bytes','zlib_base64'}
STATUSES=('observed','packet_bound_reached','helper_unavailable','helper_changed','foreign_callback_unmodified',
    'owned_profile_depth_bound_reached','parent_row_bound_reached')
GAPS={'selected_import_source_preflight_unqualified','resolver_source_approval_unavailable','selected_resolver_function_unavailable',
    'selected_resolver_source_unqualified','config_decision_preparation_unavailable','config_decision_parent_depth_bound_reached',
    'config_decision_active_bound_reached','resolver_auto_parent_unobserved','config_decision_entry_unobserved',
    'config_decision_observation_unavailable','config_decision_owned_hook_unavailable','config_decision_previous_callback_changed',
    'config_decision_source_or_actor_after_unqualified','config_decision_selected_function_identity_changed',
    'config_decision_resolver_after_unqualified','config_decision_call_unfinished','config_decision_detail_bound_reached',
    'resolver_literal_boolean_return_unobserved'}


def integer(v):return type(v) is int and 0<=v<2**63


COVERAGE_GAPS={'config_decision_detail_bound_reached','config_decision_call_unfinished',
    'config_decision_active_bound_reached','resolver_auto_parent_unobserved','config_decision_entry_unobserved'}


def decode_capsule(value):
    if (type(value) is not dict or set(value)!=CAPSULE_FIELDS or value['schema']!='guard-sglang-config-decision-capsule/1'
            or value['probe_sha256']!=config_decision.PROBE_SOURCE_SHA256
            or value['preflight_sha256']!=raw.PREFLIGHT_SOURCE_SHA256 or not preflight.digest(value['policy_sha256'])
            or type(value['status']) is not str or value['status'] not in STATUSES):
        raise ValueError('SGLANG_CONFIG_DECISION_CAPSULE_UNVERIFIED')
    if value['status']!='observed':
        if value['zlib_base64'] is not None or (value['status']=='packet_bound_reached' and
                (not preflight.digest(value['packet_sha256']) or not integer(value['packet_bytes']))) or (
                value['status']!='packet_bound_reached' and any(value[k] is not None for k in ('packet_sha256','packet_bytes'))):
            raise ValueError('SGLANG_CONFIG_DECISION_CAPSULE_UNVERIFIED')
        return None
    try:
        if (type(value['zlib_base64']) is not str or len(value['zlib_base64'])>raw.MAX_COMPRESSED_TEXT
                or not preflight.digest(value['packet_sha256']) or not integer(value['packet_bytes'])
                or not 0<value['packet_bytes']<=raw.MAX_PACKET_BYTES):raise ValueError
        decoder=zlib.decompressobj();payload=decoder.decompress(base64.b64decode(value['zlib_base64'],validate=True),raw.MAX_PACKET_BYTES+1)
        if (not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or len(payload)!=value['packet_bytes']
                or sha256_hex(payload)!=value['packet_sha256']):raise ValueError
        def unique(pairs):
            result=dict(pairs)
            if len(result)!=len(pairs):raise ValueError
            return result
        packet=json.loads(payload,object_pairs_hook=unique,parse_constant=lambda v:(_ for _ in ()).throw(ValueError()))
        if canonical_json(packet)!=payload:raise ValueError
    except (ValueError,TypeError,RecursionError,zlib.error):raise ValueError('SGLANG_CONFIG_DECISION_PACKET_BYTES_UNVERIFIED') from None
    validate_packet(packet)
    return packet


def validate_packet(p):
    fields={'schema','policy_sha256','initial_identity','selection_finished_ns','source_context','root_body_code_sha256',
        'root_frame_entry_observed','root_frame_python_exit_observed',
        'started_ns','finished_ns','source_before','source_after','resolver_source_before','resolver_source_after',
        'totals','unfinished_calls','details','details_omitted','owned_hook_active','previous_callback_preserved','gaps',
        'actual_import_or_policy_effect_verified','producer_authenticated','whole_check_verified'}
    if (type(p) is not dict or set(p)!=fields or p['schema']!='guard-sglang-config-decision-events/1'
            or not preflight.digest(p['policy_sha256']) or any(not integer(p[k]) for k in ('started_ns','finished_ns','unfinished_calls','details_omitted'))
            or p['started_ns']>p['finished_ns'] or p['unfinished_calls']>raw.MAX_ACTIVE
            or p['root_body_code_sha256'] is not None and not preflight.digest(p['root_body_code_sha256'])
            or type(p['details']) is not list or len(p['details'])>raw.MAX_DETAILS
            or type(p['totals']) is not dict or set(p['totals'])!={'auto_calls','auto_exits','resolver_calls','resolver_exits'}
            or any(not integer(v) for v in p['totals'].values())
            or any(type(p[k]) is not bool for k in ('owned_hook_active','previous_callback_preserved','root_frame_entry_observed','root_frame_python_exit_observed'))
            or any(p[k] is not False for k in ('actual_import_or_policy_effect_verified','producer_authenticated','whole_check_verified'))
            or type(p['gaps']) is not list or any(type(v) is not str or v not in GAPS for v in p['gaps'])
            or p['gaps']!=sorted(set(p['gaps']))):raise ValueError('SGLANG_CONFIG_DECISION_PACKET_UNVERIFIED')
    total=p['totals'];exits=total['auto_exits']+total['resolver_exits'];opened=sum(total[k+'_calls']-total[k+'_exits'] for k in ('auto','resolver'))
    if (any(total[k+'_exits']>total[k+'_calls'] for k in ('auto','resolver')) or exits!=len(p['details'])+p['details_omitted']
            or opened<p['unfinished_calls'] or not p['gaps'] and opened!=p['unfinished_calls']):
        raise ValueError('SGLANG_CONFIG_DECISION_ACCOUNTING_UNVERIFIED')
    seen={};counts={'auto':0,'resolver':0}
    for row in p['details']:
        keys={'operation','point','parent_auto_operation','started_ns','finished_ns','body_code_sha256','control_booleans',
            'literal_return_bool','python_exit_event_is_not_general_success','import_authorization_verified'}
        if (type(row) is not dict or set(row)!=keys or not integer(row['operation']) or row['operation']==0 or row['operation'] in seen
                or row['operation']>total['auto_calls']+total['resolver_calls']
                or type(row['point']) is not str or row['point'] not in ('auto','resolver')
                or not integer(row['started_ns']) or not integer(row['finished_ns'])
                or not p['started_ns']<=row['started_ns']<=row['finished_ns']<=p['finished_ns']
                or not preflight.digest(row['body_code_sha256']) or type(row['control_booleans']) is not dict
                or set(row['control_booleans'])!=set(preflight.LOCALS)
                or any(v is not None and type(v) is not bool for v in row['control_booleans'].values())
                or row['literal_return_bool'] is not None and type(row['literal_return_bool']) is not bool
                or row['point']=='auto' and (row['parent_auto_operation'] is not None or row['literal_return_bool'] is not None)
                or row['point']=='resolver' and (not integer(row['parent_auto_operation']) or not 0<row['parent_auto_operation']<row['operation'])
                or row['python_exit_event_is_not_general_success'] is not True or row['import_authorization_verified'] is not False):
            raise ValueError('SGLANG_CONFIG_DECISION_DETAIL_UNVERIFIED')
        seen[row['operation']]=row;counts[row['point']]+=1
    if any(counts[k]>total[k+'_exits'] for k in counts):raise ValueError('SGLANG_CONFIG_DECISION_ACCOUNTING_UNVERIFIED')
    for row in p['details']:
        if row['point']=='resolver' and row['parent_auto_operation'] in seen:
            parent=seen[row['parent_auto_operation']]
            if parent['point']!='auto' or not parent['started_ns']<=row['started_ns']<=row['finished_ns']<=parent['finished_ns']:
                raise ValueError('SGLANG_CONFIG_DECISION_DETAIL_PARENT_UNVERIFIED')


def review_capsule(value,*,policy,parent_call,context):
    """Parent must come from the original source-qualified journal parser."""
    config_decision.validate_config_decision_policy(policy);p=decode_capsule(value)
    if value['policy_sha256']!=sha256_hex(canonical_json(policy)):raise ValueError('SGLANG_CONFIG_DECISION_POLICY_BINDING_UNVERIFIED')
    gaps=set();observations=[]
    if p is None:gaps.add('config_decision_'+value['status'])
    else:
        if p['policy_sha256']!=value['policy_sha256']:raise ValueError('SGLANG_CONFIG_DECISION_POLICY_BINDING_UNVERIFIED')
        gaps.update(p['gaps']);identity=p['initial_identity'];before=p['source_before'];after=p['source_after'];scope=None
        if p['details_omitted']:gaps.add('config_decision_detail_bound_reached')
        if p['unfinished_calls']:gaps.add('config_decision_call_unfinished')
        if identity is None:
            if (p['selection_finished_ns'] is not None or p['source_context'] is not None or p['details']
                    or any(p['totals'].values())):
                raise ValueError('SGLANG_CONFIG_DECISION_ACTOR_UNVERIFIED')
            gaps.add('config_decision_initial_actor_unobserved')
        else:
            cfg={k:deepcopy(v) for k,v in policy.items() if k not in ('schema','resolver_source_sha256')}
            cfg.update(schema='guard-sglang-config-import-preflight-input/1',expected_context=p['source_context'],
                expected_identity=identity,selection_observed_finished_ns=p['selection_finished_ns'])
            preflight.validate(cfg,preflight.dependencies(cfg)['process'])
            if p['source_context']!=context:gaps.add('config_decision_parent_actor_unverified')
            for packet in (before,after):
                if packet is None:gaps.add('config_decision_source_bracket_unobserved');continue
                scope=project_config_import_preflight({'source_before_sha256':value['preflight_sha256'],
                    'source_after_sha256':value['preflight_sha256'],'input_sha256':sha256_hex(canonical_json(cfg)),
                    'binding_before_sha256':policy['binding_sha256'],'binding_after_sha256':policy['binding_sha256'],
                    'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},
                    'data_origin':'EXAMPLE' if policy['input_kind']=='EXAMPLE' else 'FIELD_CANDIDATE'},config=cfg)
                if not scope['selected_source_binding_preflight_qualified']:gaps.add('config_decision_source_bracket_unqualified')
            for packet in (p['resolver_source_before'],p['resolver_source_after']):
                if packet is None:gaps.add('config_decision_resolver_source_unobserved');continue
                if policy['resolver_source_sha256'] is None or not valid_snapshot(packet,module_name=raw.RESOLVER_MODULE,
                        qualname=raw.RESOLVER_POINT,source_sha256=policy['resolver_source_sha256'],
                        body_code_sha256=packet.get('body_code_sha256'),context=context,latest_ns=p['finished_ns']):
                    raise ValueError('SGLANG_CONFIG_DECISION_RESOLVER_SOURCE_UNVERIFIED')
                if not packet['selected_current_body_file_correspondence']:gaps.add('config_decision_resolver_source_unqualified')
        eligible=bool(parent_call.get('source_pair_verified') is True and parent_call.get('phase') in ('RETURN','RAISE')
            and parent_call.get('profile_hook_installed') is True and parent_call.get('profile_hook_restored') is True
            and parent_call.get('body_calls',0)>0 and parent_call.get('body_exits',0)>0
            and p['root_body_code_sha256']==parent_call.get('body_code_sha256')
            and p['root_frame_entry_observed'] and p['root_frame_python_exit_observed']
            and p['owned_hook_active'] and p['previous_callback_preserved'])
        if not eligible:gaps.add('config_decision_parent_body_or_hook_unverified')
        for row in p['details']:
            if not parent_call['started_ns']<=row['started_ns']<=row['finished_ns']<=parent_call['finished_ns']:
                gaps.add('config_decision_parent_clock_unverified')
        if before and after and not (p['started_ns']<=before['started_ns']<=before['finished_ns']<=parent_call['finished_ns']
                and parent_call['started_ns']<=after['started_ns']<=after['finished_ns']<=p['finished_ns']):
            gaps.add('config_decision_source_clock_unverified')
        if before and after and before['finished_ns']>after['started_ns']:gaps.add('config_decision_source_clock_unverified')
        if before and after:
            a,b=before['auto_config_source'],after['auto_config_source']
            if a is None or b is None or any(a[k]!=b[k] for k in ('source_file_identity','selected_path_sha256','body_code_sha256')):
                gaps.add('config_decision_auto_source_file_bracket_unverified')
        rb,ra=p['resolver_source_before'],p['resolver_source_after']
        if before and after and rb and ra:
            if not (before['finished_ns']<=rb['started_ns']<=rb['finished_ns']<=parent_call['started_ns']
                    <=after['started_ns']<=after['finished_ns']<=ra['started_ns']<=ra['finished_ns']<=p['finished_ns']):
                gaps.add('config_decision_source_clock_unverified')
        by_operation={r['operation']:r for r in p['details']}
        for row in p['details']:
            if row['point']!='resolver' or row['literal_return_bool'] is None:continue
            auto=by_operation.get(row['parent_auto_operation']);source_row=p['resolver_source_before']
            if auto is None:gaps.add('config_decision_auto_parent_detail_unobserved');continue
            local_source=bool(source_row and before and before['auto_config_source']
                and row['body_code_sha256']==source_row['body_code_sha256']
                and auto['body_code_sha256']==before['auto_config_source']['body_code_sha256'])
            if not local_source:
                gaps.add('config_decision_child_source_code_unverified')
            observations.append({'resolver_operation':row['operation'],'auto_operation':auto['operation'],
                'literal_resolver_return_bool':row['literal_return_bool'],'control_booleans':deepcopy(row['control_booleans']),
                'started_ns':row['started_ns'],'finished_ns':row['finished_ns'],
                'recorded_child_code_matches_approved_source':local_source,
                'same_source_parent_child_fact_qualified':False,'import_authorization_verified':False})
        if not observations:gaps.add('config_decision_literal_return_unobserved')
        if not gaps-COVERAGE_GAPS-{'config_decision_child_source_code_unverified','config_decision_auto_parent_detail_unobserved'}:
            for row in observations:row['same_source_parent_child_fact_qualified']=True
            for row in observations:
                if not row['recorded_child_code_matches_approved_source']:row['same_source_parent_child_fact_qualified']=False
    return {'schema':'guard-sglang-config-decision-review/1','capsule_sha256':sha256_hex(canonical_json(value)),
        'policy_sha256':value['policy_sha256'],'observations':observations,'missing':sorted(gaps),
        'detail_coverage_complete':bool(p is not None and p['root_frame_entry_observed']
            and p['root_frame_python_exit_observed'] and p['owned_hook_active'] and not gaps&COVERAGE_GAPS),
        'inline_parent_original_is_one_observation':True,'import_authorization_verified':False,
        'actual_policy_effect_verified':False,'whole_check_verified':False}
