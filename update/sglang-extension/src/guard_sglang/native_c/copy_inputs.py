"""Prepare approved nonsecret test credential-copy inputs, never issue a key."""
from copy import deepcopy
from datetime import datetime
import re
from guard.models import DataOrigin,canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope

OPAQUE=re.compile('[0-9a-f]{32}');HASH=re.compile('[0-9a-f]{64}')
ACTIONS={'replace','recall','delete','restrict'}
LOCATIONS={'FILE','ENV','MOUNT','SECRET_OBJECT','IMAGE','BACKUP','RECIPIENT','OTHER'}


def _stamp(v):
    if type(v) is not str or not 0<len(v)<=40:raise ValueError('C_COPY_TIME_INVALID')
    at=datetime.fromisoformat(v.replace('Z','+00:00'))
    if at.tzinfo is None or at.utcoffset() is None:raise ValueError('C_COPY_TIME_INVALID')
    return at


def prepare_copy_inputs(*,env,policy,target_sha256,session,family_id,issuer_ref,copies,validity_start,validity_end):
    _scope(env);values=policy.values.get('PLT-12')
    if (not policy.hash_ok() or policy.data_origin is not DataOrigin.EXAMPLE or type(values) is not dict
            or set(values)!={'copy_treatments','copy_max_record_delay_ms'}
            or type(values['copy_max_record_delay_ms']) is not int or not 0<=values['copy_max_record_delay_ms']<=600000
            or type(values['copy_treatments']) is not dict or not 0<len(values['copy_treatments'])<=64
            or type(copies) is not list or not 0<len(copies)<=64
            or type(target_sha256) is not str or HASH.fullmatch(target_sha256) is None
            or any(type(x) is not str or OPAQUE.fullmatch(x) is None for x in (session,family_id))
            or type(issuer_ref) is not dict or set(issuer_ref)!={'kind','id','revision','sha256'} or issuer_ref['kind']!='EVD'
            or type(issuer_ref['revision']) is not int or not 1<=issuer_ref['revision']<2**31
            or type(issuer_ref['id']) is not str or not issuer_ref['id'] or type(issuer_ref['sha256']) is not str or HASH.fullmatch(issuer_ref['sha256']) is None):
        raise ValueError('C_COPY_APPROVED_TRIAL_INPUT_REQUIRED')
    start,end=_stamp(validity_start),_stamp(validity_end)
    if not 0<(end-start).total_seconds()<=600:raise ValueError('C_COPY_TRIAL_WINDOW_INVALID')
    fields={'copy_id','generation','location_id','location_kind','recipient_id','required_action','deadline_at','retention_exception'}
    ids=set()
    for copy in copies:
        if (type(copy) is not dict or set(copy)!=fields
                or any(type(copy[k]) is not str or OPAQUE.fullmatch(copy[k]) is None for k in ('copy_id','location_id','recipient_id'))
                or copy['copy_id'] in ids or copy['location_kind'] not in LOCATIONS or copy['required_action'] not in ACTIONS
                or type(copy['generation']) is not int or not 0<=copy['generation']<2**31
                or not start<_stamp(copy['deadline_at'])<=end):raise ValueError('C_COPY_INVENTORY_SCOPE_INVALID')
        decision={k:copy[k] for k in ('required_action','deadline_at','retention_exception')}
        if values['copy_treatments'].get(copy['copy_id'])!=decision:raise ValueError('C_COPY_TREATMENT_NOT_APPROVED')
        exception=copy['retention_exception']
        if copy['required_action']=='restrict' and exception is None:
            raise ValueError('C_COPY_RETENTION_EXCEPTION_INVALID')
        if exception is not None:
            if (type(exception) is not dict or set(exception)!={'exception_id','expires_at','restrictions_required'}
                    or type(exception['exception_id']) is not str or OPAQUE.fullmatch(exception['exception_id']) is None
                    or _stamp(exception['expires_at'])<_stamp(copy['deadline_at'])
                    or type(exception['restrictions_required']) is not list or not 1<=len(exception['restrictions_required'])<=4
                    or any(type(x) is not str or x not in {'access-denied','read-only','audited','not-exported'} for x in exception['restrictions_required'])
                    or len(exception['restrictions_required'])!=len(set(exception['restrictions_required']))):
                raise ValueError('C_COPY_RETENTION_EXCEPTION_INVALID')
        ids.add(copy['copy_id'])
    if ids!=set(values['copy_treatments']):raise ValueError('C_COPY_POLICY_INVENTORY_COVERAGE_INVALID')
    declared_policy={k:deepcopy(values[k]) for k in ('copy_treatments','copy_max_record_delay_ms')}
    inventory={'schema':'guard-credential-copy-inventory/1','credential_family_id':family_id,
        'policy_sha256':sha256_hex(canonical_json(declared_policy)),'copies':deepcopy(copies)}
    return {'schema':'guard-sglang-approved-copy-inputs/1','version':env.engine.version,
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'target_sha256':target_sha256,'session':session,'issuer_ref':deepcopy(issuer_ref),
        'validity_start':validity_start,'validity_end':validity_end,'inventory':inventory,
        'inventory_sha256':sha256_hex(canonical_json(inventory)),'copy_policy':declared_policy,
        'material_scope':'approved own test credential descriptors only; no credential value/hash or public marker used',
        'credential_issued':False,'copy_created':False,'actual_issuer_verified':False,'whole_check_verified':False,
        'required_actual_inputs':['existing approved issuer and credential-family/generation binding',
            'actual test credential copy/location/recipient inventory','same-copy create/treatment/absence and reuse refusal originals',
            'actual producer/source/clock authority and explicit retention decision']}


def review_copy_action_inputs(prepared,raw_actions):
    """Read original action claims; private marker handling cannot prove credentials."""
    if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-approved-copy-inputs/1'
            or sha256_hex(canonical_json(prepared['inventory']))!=prepared['inventory_sha256']
            or type(raw_actions) is not list or len(raw_actions)>256):raise ValueError('C_COPY_PREPARED_ACTION_SCOPE_INVALID')
    expected={c['copy_id']:c for c in prepared['inventory']['copies']};seen=set();rows=[]
    start,end=_stamp(prepared['validity_start']),_stamp(prepared['validity_end'])
    for raw in raw_actions:
        if type(raw) is not bytes or not 0<len(raw)<=65536:raise ValueError('C_COPY_ACTION_ORIGINAL_INVALID')
        value=strict_json(raw,limit=65536)
        fields={'schema','operation_id','copy_id','generation','location_id','recipient_id','at','action','outcome'}
        if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-owned-copy-action/1'
                or type(value['operation_id']) is not str or OPAQUE.fullmatch(value['operation_id']) is None
                or value['operation_id'] in seen
                or any(type(value[k]) is not str or OPAQUE.fullmatch(value[k]) is None for k in ('copy_id','location_id','recipient_id'))
                or type(value['generation']) is not int or not 0<=value['generation']<2**31
                or value['copy_id'] not in expected
                or type(value['action']) is not str or value['action'] not in {'create',*ACTIONS}
                or type(value['outcome']) is not str or value['outcome'] not in {'completed','failed','unavailable'}
                or not start<=_stamp(value['at'])<=end):raise ValueError('C_COPY_ACTION_ORIGINAL_INVALID')
        copy=expected[value['copy_id']]
        if any(value[k]!=copy[k] for k in ('generation','location_id','recipient_id')) or value['action'] not in {'create',copy['required_action']}:
            raise ValueError('C_COPY_ACTION_IDENTITY_CHANGED')
        seen.add(value['operation_id']);rows.append({'copy_id':copy['copy_id'],'generation':copy['generation'],
            'location_id':copy['location_id'],'recipient_id':copy['recipient_id'],'action':value['action'],'outcome':value['outcome'],
            'original_sha256':sha256_hex(raw),'reported_at':value['at'],
            'reported_before_deadline':_stamp(value['at'])<=_stamp(copy['deadline_at'])})
    return {'schema':'guard-sglang-copy-action-input-review/1','inventory_sha256':prepared['inventory_sha256'],
        'actions':rows,'actual_credential_copy_membership_verified':False,'actual_treatment_verified':False,
        'issuer_or_reuse_enforcer_verified':False,'whole_check_verified':False,
        'missing_real_enforcement_evidence':True}
