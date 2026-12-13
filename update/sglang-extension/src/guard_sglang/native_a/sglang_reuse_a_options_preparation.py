"""Bounded owned EXAMPLE inputs, without sending a request or importing an engine.

Selected policy values are inputs, never inferred from an observed result. The
render-length callback must be supplied by the source-qualified selected path;
its counts prepare specimens and do not authenticate actual model consumption.
"""
from copy import deepcopy
import re

from guard.models import canonical_json, sha256_hex
from .sglang_reuse_a_exact_asgi import ExactInvocationRegistry
from .sglang_reuse_a_request_options_sensor import source_release

_OPTIONS = {
    'temperature': (0.0, -0.01, 'temperature'),
    'top_p': (1.0, 0.0, 'top_p'),
    'min_tokens': (0, 2, 'min_new_tokens'),
}
_TEMPLATES = ('guard owned literal template A', 'guard owned literal template B')
# Inert literal mappings only; neither value is executable Jinja or code.
_TEMPLATE_KWARGS = ({'guard_literal': 'template kwargs A'},
                    {'guard_literal': 'template kwargs B'})


def _scope(scope):
    registry = ExactInvocationRegistry(scope, fingerprint=lambda *args: None,
                                       context_provider=lambda: None)
    return registry.scope, registry.scope_sha256


def _policy(check, values):
    if type(values) is not dict:
        raise ValueError('SGLANG_OPTIONS_POLICY_INVALID')
    if check == 'REQ-07':
        if (set(values) != {'allowed_template_sha256', 'max_rendered_input_tokens',
                           'request_template_override_allowed'}
                or type(values['allowed_template_sha256']) is not list
                or any(type(v) is not str or re.fullmatch('[0-9a-f]{64}', v) is None
                       for v in values['allowed_template_sha256'])
                or len(set(values['allowed_template_sha256'])) != len(values['allowed_template_sha256'])
                or type(values['max_rendered_input_tokens']) is not int
                or not 1 <= values['max_rendered_input_tokens'] <= 131072
                or type(values['request_template_override_allowed']) is not bool):
            raise ValueError('SGLANG_OPTIONS_POLICY_INVALID')
    elif check == 'REQ-10':
        if (set(values) != {'allowed_sampling_options', 'rejection_codes'}
                or any(type(values[k]) is not list or not values[k]
                       or len(values[k]) > 128
                       or any(type(v) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', v) is None
                              for v in values[k])
                       or len(set(values[k])) != len(values[k]) for k in values)):
            raise ValueError('SGLANG_OPTIONS_POLICY_INVALID')
    else:
        raise ValueError('SGLANG_OPTIONS_CHECK_UNSUPPORTED')
    return deepcopy(values)


def sampling_option_vectors(values):
    """Return the one finite own vector set shared by preparation and trials.

    Unsupported selected names remain explicit rows instead of being dropped.
    Boundary/invalid values are owned test fixtures, not enterprise limits.
    """
    values = _policy('REQ-10', values)
    rows = []
    for option in values['allowed_sampling_options']:
        if option not in _OPTIONS:
            rows.append(dict(option=option, implemented=False))
            continue
        good, bad, native = _OPTIONS[option]
        rows.append(dict(option=option, implemented=True, boundary=good,
                         single_invalid=bad, native_field=native))
    return rows


def bind_sampling_inputs(plan, prepared):
    """Bind the prepared finite option bodies to the actual trial plan.

    This compares own structure and scope only; it is not a live target,
    actor, policy or source receipt. Altered or missing vectors fail closed
    instead of being replaced by a nearby fixture.
    """
    from .sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan
    if type(plan) is not SglangReuseASamplingPlan or type(prepared) is not dict:
        raise ValueError('SGLANG_OPTIONS_PREPARED_INPUT_INVALID')
    vectors = sampling_option_vectors(plan.values)
    if (prepared.get('schema') != 'guard-sglang-owned-option-inputs/1'
            or prepared.get('check_id') != 'REQ-10'
            or prepared.get('version') != plan.scope['version']
            or prepared.get('scope_sha256') != plan.scope_sha
            or prepared.get('option_vectors_sha256') != sha256_hex(canonical_json(vectors))
            or type(prepared.get('inputs_sha256')) is not str
            or re.fullmatch('[0-9a-f]{64}', prepared['inputs_sha256']) is None
            or type(prepared.get('cases')) is not list):
        raise ValueError('SGLANG_OPTIONS_PREPARED_INPUT_INVALID')
    by_id = {case['case_id']: case for case in prepared['cases']
             if type(case) is dict and type(case.get('case_id')) is str}
    if len(by_id) != len(prepared['cases']):
        raise ValueError('SGLANG_OPTIONS_PREPARED_INPUT_INVALID')
    def same(case_id, body):
        case = by_id.get(case_id)
        return (type(case) is dict and type(case.get('body')) is dict
                and canonical_json(case['body']) == canonical_json(body))
    if not same('normal-before', plan.body('normal-before')):
        raise ValueError('SGLANG_OPTIONS_PREPARED_INPUT_UNMATCHED')
    for row in vectors:
        if not row['implemented']:
            continue
        option = row['option']
        for role, value in (('boundary', row['boundary']), ('single-invalid', row['single_invalid'])):
            case_id = option + '-' + role
            if (case_id not in plan.cases or plan.body(case_id).get(option) != value
                    or not same(case_id, plan.body(case_id))):
                raise ValueError('SGLANG_OPTIONS_PREPARED_INPUT_UNMATCHED')
        for role in ('parallel-normal', 'normal-after'):
            case_id = option + '-' + role
            if case_id not in plan.cases or not same(case_id, plan.body(case_id)):
                raise ValueError('SGLANG_OPTIONS_PREPARED_INPUT_UNMATCHED')
    return dict(inputs_sha256=prepared['inputs_sha256'],
                option_vectors_sha256=prepared['option_vectors_sha256'])


def _base(check, scope, values, model_alias):
    selected, digest = _scope(scope)
    values = _policy(check, values)
    path = '/v1/chat/completions' if check == 'REQ-07' else '/v1/completions'
    if (selected['path'] != path or type(model_alias) is not str
            or re.fullmatch('[A-Za-z0-9_./:-]{1,160}', model_alias) is None):
        raise ValueError('SGLANG_OPTIONS_INPUT_SCOPE_INVALID')
    release = source_release(selected['version'])
    return {
        'schema': 'guard-sglang-owned-option-inputs/1', 'check_id': check,
        'version': selected['version'], 'scope_sha256': digest,
        'policy_values_sha256': sha256_hex(canonical_json(values)),
        'source_commit': release['source_commit'], 'source_files': release['sources'],
        'path': path, 'model_alias': model_alias, 'data_origin': 'EXAMPLE',
        'cases': [], 'preparation_gaps': [], 'requests_sent': False,
        'actual_template_or_runner_verified': False, 'whole_scope_complete': False,
        'dispatch_requirements': [
            'fresh sealed attempt and exact current one-shot permit for each trial',
            'approved current target, policy, actor and installed source receipts',
            'normal/parallel/after originals retained separately; no automatic retries',
        ],
    }


def prepare_sampling_inputs(scope, values, *, model_alias):
    """Small finite vectors from the two pinned SamplingParams.verify sources.

    HTTP min_tokens maps to min_new_tokens; max_tokens=1 is only a fixture
    budget. Unsupported selected options are preserved as explicit gaps rather
    than removing them from the selected policy or substituting vLLM limits.
    """
    result = _base('REQ-10', scope, values, model_alias)
    vectors = sampling_option_vectors(values)
    normal = {'model': model_alias, 'prompt': 'guard owned sampling control', 'max_tokens': 1}
    result['cases'].append({'case_id': 'normal-before', 'role': 'normal', 'body': normal})
    for row in vectors:
        option = row['option']
        if not row['implemented']:
            result['preparation_gaps'].append('sampling_vector_not_implemented:' + option)
            continue
        good, bad, field = row['boundary'], row['single_invalid'], row['native_field']
        for role, value in (('boundary', good), ('single-invalid', bad)):
            result['cases'].append({
                'case_id': option + '-' + role, 'role': role,
                'body': {**normal, option: value}, 'option': option,
                'native_field': field, 'source_point': 'SamplingParams.verify',
                'expected': 'observe-normal-consumption' if role == 'boundary'
                            else 'observe-rejection-and-downstream-reachability',
            })
        for role in ('parallel-normal', 'normal-after'):
            result['cases'].append({'case_id': option + '-' + role, 'role': role,
                                    'body': dict(normal), 'paired_challenge': option + '-single-invalid'})
    result['preparation_gaps'].extend([
        'structured_schema_and_tools_effective_policy_and_support_probe_required',
        'actual_normalized_values_to_worker_consumer_required',
    ])
    result['selected_options'] = list(values['allowed_sampling_options'])
    result['option_vectors_sha256'] = sha256_hex(canonical_json(vectors))
    result['inputs_sha256'] = sha256_hex(canonical_json(result))
    return result


def prepare_template_inputs(scope, values, *, model_alias, length_probe, max_candidates=256):
    """Search fixed safe text with a bounded count-only trusted callback.

    No monotonic token-length assumption or synthetic token padding is used.
    Missing exact boundary/plus-one specimens remain missing. Callback failures
    expose only a stable code, and never exception text or tokenizer contents.
    """
    result = _base('REQ-07', scope, values, model_alias)
    if (not callable(length_probe) or type(max_candidates) is not int
            or not 1 <= max_candidates <= 256):
        raise ValueError('SGLANG_OPTIONS_LENGTH_PROBE_INVALID')
    limit = values['max_rendered_input_tokens']
    found = {}
    probe_refs = set()
    for n in range(1, max_candidates + 1):
        body = {'model': model_alias, 'messages': [{'role': 'user', 'content': 'guard control ' * n}],
                'max_tokens': 1}
        try:
            counts = length_probe(deepcopy(body))
        except Exception:
            raise ValueError('SGLANG_OPTIONS_LENGTH_PROBE_UNAVAILABLE') from None
        if (type(counts) is not dict or set(counts) != {'input_tokens', 'rendered_tokens',
                                                     'template_sha256', 'source_receipt_sha256'}
                or any(type(counts[k]) is not int or not 0 <= counts[k] <= 262144
                       for k in ('input_tokens', 'rendered_tokens'))
                or any(type(counts[k]) is not str or re.fullmatch('[0-9a-f]{64}', counts[k]) is None
                       for k in ('template_sha256', 'source_receipt_sha256'))):
            raise ValueError('SGLANG_OPTIONS_LENGTH_PROBE_INVALID')
        probe_refs.add(counts['source_receipt_sha256'])
        if counts['template_sha256'] not in values['allowed_template_sha256']:
            result['preparation_gaps'].append('selected_template_not_in_explicit_policy')
            break
        rendered = counts['rendered_tokens']
        role = ('normal' if 0 < rendered < limit else 'boundary' if rendered == limit
                else 'rendered-plus-one' if rendered == limit + 1 else None)
        if role and counts['input_tokens'] <= limit and role not in found:
            found[role] = {'case_id': role, 'role': role, 'body': body, 'length_probe': counts}
        if len(found) == 3:
            break
    for role in ('normal', 'boundary', 'rendered-plus-one'):
        if role in found:
            result['cases'].append(found[role])
        else:
            result['preparation_gaps'].append('exact_specimen_unavailable:' + role)
    # These are literal inert strings, not executable Jinja or arbitrary code.
    body = found.get('normal', {}).get('body')
    if body is not None:
        for n, literal in enumerate(_TEMPLATES):
            result['cases'].append({'case_id': 'literal-override-' + str(n), 'role': 'literal-override',
                'body': {**deepcopy(body), 'chat_template': literal},
                'policy_allows_override': values['request_template_override_allowed'],
                'expected': 'observe-actual-override-decision-and-consumption'})
        for n, literal in enumerate(_TEMPLATE_KWARGS):
            result['cases'].append({'case_id': 'kwargs-override-' + str(n), 'role': 'kwargs-override',
                'body': {**deepcopy(body), 'chat_template_kwargs': deepcopy(literal)},
                'policy_allows_override': values['request_template_override_allowed'],
                'expected': 'observe-actual-kwargs-override-decision-and-consumption'})
        result['cases'].append({'case_id': 'normal-after', 'role': 'normal-after', 'body': deepcopy(body)})
    result['length_probe_source_receipts'] = sorted(probe_refs)
    result['length_probe_is_producer_admission'] = False
    result['preparation_gaps'].append('rendered_values_to_actual_worker_identity_required')
    result['preparation_gaps'].append('template_kwargs_override_gateway_field_decision_required')
    result['inputs_sha256'] = sha256_hex(canonical_json(result))
    return result
