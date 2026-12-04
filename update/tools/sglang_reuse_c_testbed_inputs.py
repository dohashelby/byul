"""Minimal synthetic testbed input review. No requests, sends or credentials."""
from urllib.parse import urlsplit
import re

from guard.adapters.engine_provider import get_provider
from guard.executors.usage_report import receipts
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from tools.sglang_reuse_c_deployment_inputs import _scope, usage_allowed_variant

SYNTHETIC_USAGE = {'request_count': 1}


def review_stored_owner_pair(*, env, create_body, get_body, object_id, api_model,
                             owner_principal_sha256, identity_policy_sha256,
                             create_status, get_status):
    """Use the existing provider's response shape on a saved same-owner normal pair.

    Body shapes cannot prove the effective HTTP principal, persistence or object
    authorization. The full existing REQ-06 executor performs cross-owner cases
    and must not be invoked for this single-owner-only testbed procedure.
    """
    _scope(env)
    if (any(type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v)
            for v in (owner_principal_sha256, identity_policy_sha256))
            or type(object_id) is not str or not re.fullmatch('[A-Za-z0-9_.:-]{1,200}', object_id)
            or type(api_model) is not str or not api_model
            or type(create_status) is not int or create_status != 200
            or type(get_status) is not int or get_status != 200
            or any(type(v) is not bytes for v in (create_body,get_body))):
        raise ValueError('C_TESTBED_STORED_NORMAL_INPUT_REQUIRED')
    contract = get_provider(env.engine.name).evidence_contract('stored_response_http', env)
    project = contract['response_projection']
    create, own = [project(strict_json(raw,limit=128*1024), expected_id=object_id, api_model=api_model)
                   for raw in (create_body,get_body)]
    if not all(r['object_shape_verified'] and r['object_id_matches']
               and r['probe_marker']=='owned-original' for r in (create,own)):
        raise ValueError('C_TESTBED_STORED_NORMAL_SHAPE_MISMATCH')
    return {'schema':'guard-sglang-testbed-owned-response-pair/1',
        'environment_ref':env.ref().model_dump(mode='json'),
        'object_id_sha256':sha256_hex(object_id.encode()),
        'owner_principal_sha256':owner_principal_sha256, 'identity_policy_sha256':identity_policy_sha256,
        'original_sha256':[sha256_hex(create_body),sha256_hex(get_body)],
        'create':create,'get_own':own,'same_response_object_shape_correlated':True,
        'same_returned_content':create['content_sha256']==own['content_sha256'],
        'effective_principal_verified':False,'object_authorization_verified':False,
        'store_effect_verified':False,'whole_scope_complete':False,
        'required_inputs':['actual_same_principal_HTTP_captures','separate_store_enabled_target_binding',
                           'installed_source_qualification','owned_trial_object_inventory_and_cleanup']}


def internal_usage_plan(*, env, namespace, current_policy, variant_policy, sink_bindings):
    """Require one explicit same-namespace service and a public count-only payload."""
    if (type(namespace) is not str or not re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',namespace)
            or type(variant_policy) is not dict
            or set(variant_policy) != {'usage_allowed','usage_report_paths','usage_settings_fresh_process',
                                       'allowed_usage_fields','allowed_usage_sinks'}
            or variant_policy.get('allowed_usage_fields') != ['request_count']
            or variant_policy.get('usage_settings_fresh_process') is not True
            or type(variant_policy.get('allowed_usage_sinks')) is not list
            or len(variant_policy['allowed_usage_sinks']) != 1):
        raise ValueError('C_TESTBED_INTERNAL_USAGE_SCOPE_REQUIRED')
    sink, = variant_policy['allowed_usage_sinks']
    if type(sink) is not str:
        raise ValueError('C_TESTBED_INTERNAL_USAGE_SCOPE_REQUIRED')
    url = urlsplit(sink)
    host = url.hostname or ''
    try:
        port = url.port
    except ValueError:
        raise ValueError('C_TESTBED_INTERNAL_SINK_REQUIRED') from None
    if (url.scheme not in {'http','https'} or url.username is not None or url.password is not None
            or url.query or url.fragment or port is not None and not 1<=port<=65535
            or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.'+re.escape(namespace)+r'\.svc(?:\.cluster\.local)?',host)):
        raise ValueError('C_TESTBED_INTERNAL_SINK_REQUIRED')
    plan = usage_allowed_variant(env=env,current_policy=current_policy,variant_policy=variant_policy,
        sink_bindings=sink_bindings,selected_fields=['request_count'])
    return {**plan,'testbed_namespace':namespace,'synthetic_payload':dict(SYNTHETIC_USAGE),
        'synthetic_payload_sha256':sha256_hex(canonical_json(SYNTHETIC_USAGE)),
        'sender_classification':'synthetic-test-sender-only','engine_usage_generation_verified':False,
        'actual_namespace_binding_verified':False,'whole_scope_complete':False}


def review_internal_usage_receipt(plan, raw):
    """Read the existing receipt format; it carries no payload hash or sender ID."""
    if type(raw) is not bytes or not 0 < len(raw) <= 65536 or not raw.endswith(b'\n'):
        raise ValueError('C_TESTBED_USAGE_RECEIPT_REQUIRED')
    policy = plan['variant_policy']
    if (plan['variant_policy_sha256'] != sha256_hex(canonical_json(policy))
            or policy['allowed_usage_fields'] != ['request_count'] or len(policy['allowed_usage_sinks']) != 1):
        raise ValueError('C_TESTBED_USAGE_POLICY_MISMATCH')
    rows = receipts([strict_json(line,limit=65536) for line in raw[:-1].split(b'\n')])
    if (len(rows) != 1 or rows[0]['sink'] != policy['allowed_usage_sinks'][0]
            or rows[0]['fields'] != ['request_count'] or rows[0]['received_monotonic_ns'] <= 0
            or rows[0]['bytes'] != len(canonical_json(SYNTHETIC_USAGE))):
        raise ValueError('C_TESTBED_USAGE_RECEIPT_MISMATCH')
    return {'schema':'guard-testbed-internal-usage-receipt-review/1',
        'original_sha256':sha256_hex(raw),'declared_receipt_fields_and_length_match':True,
        'same_payload_verified':False,'sender_authenticated':False,'engine_usage_generation_verified':False,
        'receipt_clock_context_verified':False,'whole_scope_complete':False}
