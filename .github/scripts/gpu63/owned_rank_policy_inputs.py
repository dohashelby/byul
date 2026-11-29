"""Inspect pinned decisions and validate a separate owned copy observation."""

import ast
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile


V1 = 'd5f3ac268727908542dade4edd3eba7ac9af0aed654295eda4055c3e7ea9d2ab'
V2 = 'c5c47030710e016171308f6c17cbc4cf045cac6ebceaa16ac3e2f580c5b29d24'
GATEWAY_PREPARATION = 'd3e15ad32c0e36cb2029cf595483444bea960a60b7e2a3b18cdfc6db9a051be0'


def declared_serving_flags(container):
    rows = {row['name']: row for row in container.get('env', [])}
    result = {}
    for key in ('VLLM_SERVER_DEV_MODE', 'PYTHONASYNCIODEBUG', 'VLLM_NO_USAGE_STATS', 'DO_NOT_TRACK',
                'VLLM_USAGE_STATS_SERVER', 'HF_HUB_OFFLINE'):
        row = rows.get(key)
        if row is None:
            result[key] = 'unset'
        else:
            flag = row.get('value')
            result[key] = flag if flag in ('0', '1', 'true', 'false') else 'set'
    return result


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path, expected):
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError('approved source digest differs')
    return data


def decisions(update):
    base = json.loads(pin(update/'docs/dev-1/mvp-enterprise-policy-20261116.json', V1))
    amendment = json.loads(pin(update/'docs/dev-1/mvp-enterprise-policy-20261118.json', V2))
    if (base['status'], amendment['status']) != ('CONFIRMED','CONFIRMED') or amendment['base_document']['file_sha256'] != V1:
        raise ValueError('approved V1 and V2 decision custody is unverified')
    wanted = {'LIF-12':{'retry_policy_mode','retry_limits'}, 'OBS-01':{'observation_required_events'},
              'OBS-02':{'profiler_required_ranks','observation_state_required_components'},
              'REQ-05':{'selected_model_grants'}, 'PLT-12':{'copy_treatments','copy_max_record_delay_ms'}}
    scoped = {c:{} for c in wanted}
    for row in base['decisions']:
        group = row['check_id']
        if group in wanted and row['key'] in wanted[group]:
            scoped[group][row['key']] = row['value']
    if any(set(scoped[c])!=wanted[c] for c in wanted):
        raise ValueError('required V1 decision missing')
    return {'v1_id':base['id'],'v1_file_sha256':V1,'v2_id':amendment['id'],
            'v2_file_sha256':V2,'v2_scope':amendment['scope'],'rules':scoped}


def gateway_source(update):
    tool = pin(update/'tools/mvp_gateway_preparation.py', GATEWAY_PREPARATION)
    module = ast.parse(tool)
    constants = {node.targets[0].id:ast.literal_eval(node.value) for node in module.body
                 if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)
                 and node.targets[0].id in ('GATEWAY_IMAGE','PRODUCER_LAYER','PRODUCER_MEMBER','PRODUCER_SHA256')}
    layer = constants['PRODUCER_LAYER'].rsplit('/',1)[1]
    proc = subprocess.run(['ctr','-n','k8s.io','content','get','sha256:'+layer],capture_output=True,timeout=20)
    actual = None
    if proc.returncode==0 and digest(proc.stdout)==layer:
        with tarfile.open(fileobj=io.BytesIO(proc.stdout),mode='r:*') as z:
            items = [m for m in z.getmembers() if m.name.lstrip('./')==constants['PRODUCER_MEMBER']]
            if len(items)==1 and items[0].isfile() and items[0].size<=256*1024:
                actual = digest(z.extractfile(items[0]).read())
    checkout = update.parent/'runtime/src/serving_runtime/gateway/request_records.py'
    checkout_digest = digest(checkout.read_bytes()) if checkout.is_file() else None
    return {'preparation_source_sha256':GATEWAY_PREPARATION,'approved_image':constants['GATEWAY_IMAGE'],
            'expected_approved_producer_source_sha256':constants['PRODUCER_SHA256'],'cached_layer_sha256':layer,
            'cached_approved_producer_source_sha256':actual,'cached_producer_matches_review':actual==constants['PRODUCER_SHA256'],
            'checkout_producer_source_sha256':checkout_digest,'checkout_matches_approved_producer':checkout_digest==actual if actual else None,
            'reviewed_entrypoints':[n.name for n in module.body if isinstance(n,ast.FunctionDef) and n.name in ('prepare_pair','bind_gateway')]}


def validate_copy_receipt(measured, approved, *, pod_uid):
    from guard.executors.credential_copy_contract import INVENTORY_SCHEMA, validate_inventory

    rule = approved['rules']['PLT-12']['copy_treatments']
    if (rule != {'rule':'delete_all_owned_canary_credential_copies','deadline_from_start_ms':30000,
                 'retention_exception':None,'require_bounded_owned_inventory':True}
            or measured['pod_uid']!=pod_uid or measured['deadline_ms']!=rule['deadline_from_start_ms']
            or measured['retention_exception'] is not None):
        raise ValueError('isolated copy observation differs from approved V1 rule')
    declared = {'schema':INVENTORY_SCHEMA,'credential_family_id':measured['credential_family_id'],
                'policy_sha256':approved['v1_file_sha256'],'copies':[
                    {**row,'required_action':'delete','deadline_at':measured['deadline_at'],'retention_exception':None}
                    for row in measured['selection']]}
    validate_inventory(declared, expected_policy_sha256=approved['v1_file_sha256'])
    actual = {r['copy_id']:r for r in measured['treatments_observed']}
    expected = {row['copy_id'] for row in declared['copies']}
    if set(actual)!=expected or len(actual)!=len(measured['treatments_observed']):
        raise ValueError('selected copies and observed file treatments differ')
    return {'validated_selection_contract':True,'selection_count':len(expected),'observed_inert_file_deletions_within_30s':sum(
                r['exact_source_inode_match'] and r['within_rule_deadline'] and r['absence_confirmed_with_enoent'] for r in actual.values()),
            'observed_scope':measured,'approved_decision_file_sha256':approved['v1_file_sha256'],
            'product_approval_and_treatment_binding':None}
