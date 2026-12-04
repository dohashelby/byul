"""Audit GPU preparation separately from registry availability and GPU results.

This command performs no HTTP, Kubernetes, cloud, engine or GPU operation.
It deliberately reports unknown implementation coverage as review-required.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import inspect
import json
from pathlib import Path
import tomllib

from guard.adapters.engine_provider import get_provider
from guard.configuration import (
    GATEWAY_ROUTE_CONTROL, RECORD_DELIVERY_SESSION_OPTION, REVIEWED_NORMAL_CASES,
    for_check, for_side, reviewed_check_settings,
)
from guard.executors.registry import build_executor
from guard.models import load_pack
from tools import campaign_config
from tools import sglang_campaign as campaign
from tools.verify_req10_consumption import approved_manifest, verify_inventory

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ROOT / 'examples/sglang-aws'

# Compare each selected implementation to the same provider entry points the
# product uses for target validation and collection.
SOURCE_PATHS = {
    'LIF-01': ('normal_startup_load_factory', 'normal_startup_target_validator',
               'supply_load_candidate_collection'),
    'SUP-07': ('normal_supply_metadata_factory', 'normal_compile_cache_target_validator',
               'supply_candidate_collection'),
    'SUP-12': ('normal_supply_metadata_factory', 'normal_safetensors_reader_target_validator',
               'supply_candidate_collection'),
}
GATEWAY_CONTROL_CHECKS = frozenset({'REQ-01', 'REQ-03', 'REQ-13'})


def _static_dispatch(pack, spec, cid, side, config=None):
    check = pack.checks[cid]
    mode = reviewed_check_settings(cid) if cid in REVIEWED_NORMAL_CASES else {}
    override = campaign.ENV_S_SCOPED_OVERRIDES.get(cid) or campaign.SCOPED_CONSUMERS.get(cid)
    if override is not None:
        mode = override[1]
    if cid == 'PLT-09':
        selected = (config is None or RECORD_DELIVERY_SESSION_OPTION in
                    for_check(for_side(config, side), check.executor, cid).get(check.executor, {}))
        if selected:
            mode = {RECORD_DELIVERY_SESSION_OPTION: '<side OBS-11 session>'}
    if cid in GATEWAY_CONTROL_CHECKS and config is not None:
        settings = for_check(for_side(config, side), check.executor, cid).get(check.executor, {})
        if GATEWAY_ROUTE_CONTROL in settings:
            mode = {GATEWAY_ROUTE_CONTROL: '<side OBS-01 Gateway control>'}
    # A non-existent marker is never a generated target or an ENV binding.
    settings = {'target': '/EXAMPLE/NOT_A_TARGET.json', **mode}
    version = spec['releases'][side]['version']
    factory = build_executor(check.executor, 'kubernetes', {check.executor: settings},
                             engine=spec['engine'], version=version)
    filename = Path(inspect.getfile(type(factory))).resolve()
    return {'version': version, 'executor_class': type(factory).__name__,
            'executor_source': filename.relative_to(ROOT).as_posix(),
            'executor_source_sha256': hashlib.sha256(filename.read_bytes()).hexdigest(),
            'mode': mode, 'constructed_without_io': True}


def _source_gap(spec, cid, side, dispatch):
    contracts = SOURCE_PATHS.get(cid)
    if contracts is None or not dispatch.get('constructed_without_io'):
        return None
    provider = get_provider(spec['engine'])
    factory, validator, collector = contracts
    version = spec['releases'][side]['version']
    try:
        selected = provider.evidence_contract(factory, version)
        validates_target = callable(provider.evidence_contract(validator))
    except (KeyError, TypeError, ValueError):
        selected, validates_target = None, False
    missing = []
    if not isinstance(selected, type) or selected.__name__ != dispatch['executor_class']:
        missing.append(factory)
    if not validates_target:
        missing.append(validator)
    if missing:
        return {'code': 'ENGINE_SUPPLY_DISPATCH_CONTRACT_MISSING',
                'contracts': missing, 'collector_to_verify_with_prepared_inputs': collector}
    return None


def assess_inputs(pack, spec, environments, policy, config):
    """Inspect real operator declarations through the product's static path."""
    from guard.application import update_readiness
    from guard.configuration import REVIEWED_NORMAL_OPTION, REVIEW_ALL_SELECTED, validate_requested_config

    selected = campaign.checks(pack, spec)
    validate_requested_config(config)
    if len(environments) != len(campaign.SIDES) or set(config.get('sides', {})) != set(campaign.SIDES):
        raise ValueError('SGLANG_ENV_S_CAMPAIGN_CONFIG_MISMATCH')
    required = {pack.checks[cid].executor for cid in selected}
    model = json.loads((LOCKS / 'model-lock-env-s.json').read_bytes())
    images = json.loads((LOCKS / 'image-lock.json').read_bytes())['releases']
    for side, env in zip(campaign.SIDES, environments, strict=True):
        release = spec['releases'][side]
        image = images[side]
        if (env.engine.name != spec['engine'] or env.engine.version != release['version']
                or image['version'] != release['version']
                or env.engine.image_digest != image['pinned_image']
                or (env.model.id, env.model.revision) != (model['model_id'], model['revision'])
                or env.runtime.gpu_count != 1 or env.runtime.tp_size != 1):
            raise ValueError(f'SGLANG_ENV_S_ENVIRONMENT_MISMATCH:{side}')
        effective = for_side(config, side)
        update = effective.get('update', {})
        if (update.get('mode') != 'external' or update.get('kubernetes_candidate_binding') != 'after_baseline'
                or update.get(REVIEWED_NORMAL_OPTION) is not True or update.get(REVIEW_ALL_SELECTED) is not True
                or update.get('allowed_checks') != selected):
            raise ValueError(f'SGLANG_ENV_S_CAMPAIGN_CONFIG_MISMATCH:{side}')
        executors = effective.get('executors', {})
        if not required <= executors.keys() or set(executors.values()) != {'kubernetes'}:
            raise ValueError(f'SGLANG_ENV_S_KUBERNETES_EXECUTORS_REQUIRED:{side}')

    if campaign_config.selected_checks(pack, environments, policy) != selected:
        raise ValueError('SGLANG_ENV_S_POLICY_SCOPE_MISMATCH')
    readiness = update_readiness(pack, environments, policy, config)
    product_selected_all = sorted(readiness['selected_checks']) == selected
    support = {(row['side'], row['check_id']): row for row in readiness['check_support']}
    failures = {row['check'] for row in readiness['checks'] if not row['ok']}
    report = {
        'static_preparation_passed': readiness['ready'] and product_selected_all,
        'execution_ready_from_product_preflight': readiness['execution_ready'] and product_selected_all,
        'product_selected_all_checks': product_selected_all,
        'declared_inputs': readiness['checks'],
        'limitations': readiness['limitations'],
        'field_validation_pending': ['owned cluster and Pod identities', 'driver and GPU',
                                     'installed source and model snapshot', 'live startup sequence'],
    }
    rows = {}
    for side in campaign.SIDES:
        for cid in selected:
            scope = f'inputs:{side}/{cid}'
            result = support.get((side, cid))
            rows[side, cid] = {
                'check_support': result['status'] if result else 'UNVERIFIED',
                'support_reasons': result.get('reasons', []) if result else [],
                'declared_input_error': scope in failures,
            }
    return report, rows


def audit(pack, spec, *, inputs=None):
    """Return 44 check rows and 88 static selections, never a GPU-ready claim."""
    for side in campaign.SIDES:
        release = spec['releases'][side]
        if release['image_tag'] != 'lmsysorg/sglang:v' + release['version']:
            raise ValueError('SGLANG_STAGE1_RELEASE_BINDING_INVALID')
    verify_inventory(ROOT.parent)
    manifest_sha = approved_manifest(ROOT.parent)
    if manifest_sha is None:
        raise ValueError('SOURCE_REVIEW_RECEIPT_REQUIRED')
    input_report, input_rows = assess_inputs(pack, spec, *inputs) if inputs is not None else (None, {})
    config = inputs[2] if inputs is not None else None
    rows = []
    for cid in campaign.checks(pack, spec):
        check = pack.checks[cid]
        sides, gaps = {}, []
        for side in campaign.SIDES:
            try:
                sides[side] = _static_dispatch(pack, spec, cid, side, config)
            except (KeyError, TypeError, ValueError) as error:
                sides[side] = {'constructed_without_io': False, 'error': str(error)}
                gaps.append({'side': side, 'code': 'EXECUTOR_CONSTRUCTION_FAILED'})
            gap = _source_gap(spec, cid, side, sides[side])
            if gap:
                gaps.append({'side': side, **gap})
            if (side, cid) in input_rows:
                sides[side]['input_assessment'] = input_rows[side, cid]
        candidate = any('Candidate' in value.get('executor_class', '') for value in sides.values())
        passive_delivery = cid == 'PLT-09' and all(
            RECORD_DELIVERY_SESSION_OPTION in value.get('mode', {}) for value in sides.values())
        gateway_control = cid in GATEWAY_CONTROL_CHECKS and all(
            GATEWAY_ROUTE_CONTROL in value.get('mode', {}) for value in sides.values())
        status = ('CODE_GAP' if gaps else 'PARTIAL_SCOPED_PATH'
                  if cid in campaign.ORIGINAL_UNREGISTERED or cid in campaign.ENV_S_SCOPED_OVERRIDES
                  or candidate or passive_delivery or gateway_control
                  or all('normal_supply_input_snapshot_only' in value.get('mode', {}) for value in sides.values())
                  else 'REVIEW_REQUIRED')
        rows.append({'check_id': cid, 'executor': check.executor,
                     'implementation_status': status, 'sides': sides,
                     'proven_code_gaps': gaps,
                     'required_observations': [item.key for item in check.required_observations],
                     'required_policy_keys': [item.key for item in check.policy_params if item.required],
                     'remaining_review': campaign.WORK.get(check.executor,
                         'Verify current target/policy bindings and the actual consumer path.'),
                     'input_status': ('STATIC_PREFLIGHT_COLLECTED' if input_report is not None
                                      else 'NOT_ASSESSED_NO_RUN_INPUTS'),
                     'gpu_validation_status': 'NOT_RUN'})
    counts = dict(Counter(row['implementation_status'] for row in rows))
    return {'schema': 'guard-sglang-stage1-audit/1',
            'source_manifest_sha256': manifest_sha,
            'audit_tool_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'campaign_tool_sha256': hashlib.sha256(Path(campaign.__file__).read_bytes()).hexdigest(),
            'pack_ref': pack.ref().model_dump(mode='json'),
            'releases': spec['releases'], 'check_count': len(rows),
            'expected_gpu_execution_rows': len(rows) * len(campaign.SIDES),
            'constructed_execution_rows': sum(s['constructed_without_io']
                for row in rows for s in row['sides'].values()),
            'implementation_counts': counts,
            'all_required_observation_code_reviewed': False,
            'run_inputs_assessed': input_report is not None, 'input_assessment': input_report,
            'ready_for_first_gpu_campaign': False,
            'gpu_executed': False,
            'readiness_blockers': (['Resolve proven code gaps.'] if counts.get('CODE_GAP') else []) + [
                'Review each required observation against its producer, collector and judge input.',
                'Assemble and validate the actual two-side policy, target, model and session inputs.',
                'Validate the single-boot startup and general-check sequence on the same workload.'],
            'checks': rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec', type=Path, default=campaign.DEFAULT_SPEC)
    parser.add_argument('--pack', type=Path, default=ROOT / 'packs/PACK-BASELINE')
    parser.add_argument('--out', type=Path, required=True)
    for flag in ('baseline', 'candidate', 'policy', 'config'):
        parser.add_argument(f'--{flag}', type=Path)
    args = parser.parse_args(argv)
    paths = (args.baseline, args.candidate, args.policy, args.config)
    if any(paths) and not all(paths):
        parser.error('--baseline, --candidate, --policy and --config are required together')
    pack = load_pack(args.pack)
    inputs = None
    if all(paths):
        from guard.collectors.file import load_environment, load_policy
        inputs = ([load_environment(path) for path in paths[:2]], load_policy(args.policy, pack),
                  tomllib.loads(args.config.read_text(encoding='utf-8')))
    result = audit(pack, campaign.read_spec(args.spec), inputs=inputs)
    raw = (json.dumps(result, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    # Preserve previous audits and their exact source binding.
    with args.out.open('xb') as stream:
        stream.write(raw)
    print(json.dumps({'out': str(args.out), 'sha256': hashlib.sha256(raw).hexdigest(),
        'check_count': result['check_count'],
        'constructed_execution_rows': result['constructed_execution_rows'],
        'implementation_counts': result['implementation_counts'],
        'run_inputs_assessed': result['run_inputs_assessed'],
        'ready_for_first_gpu_campaign': False, 'gpu_executed': False}))


if __name__ == '__main__':
    main()
