"""Same-attempt plugin selection/approval comparison, never plugin execution."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import inventory, plugin_policy, plugin_selection
from tests.builders import environment
from test_native_b_parser_support import world, envelope, ARGS


def fixture(tmp_path, monkeypatch, capsys, version, *, approved=True):
    env = environment(engine={'name': 'sglang', 'version': version},
        model={'id': inventory.MODEL[0], 'revision': inventory.MODEL[1],
               'inventory_sha256': 'f'*64})
    p, r, probe, server, _, actor, _, _, _, _ = world(
        tmp_path, monkeypatch, version, 'normal_start')
    server.prepare_server_args(ARGS)
    selection = plugin_selection.plugin_selection_evidence_inputs(
        envelope(r, probe, actor, p), preparation=p)
    recipe = inventory.plugin_inventory_contract(env)
    profile = recipe['source_profile']
    source = {'schema': 'guard-sglang-installed-image-inventory/1',
        'packages': {'sglang': [version]},
        'sources': [{'path': path, 'size': value['size'], 'sha256': value['sha256'],
                     'status': 'READ'} for path, value in profile['sources'].items()],
        'runtime_qualified': False, 'engine_started': False, 'gpu_execution': False,
        'diagnostics': []}
    from importlib import metadata
    entrypoint = metadata.EntryPoint(name='EXAMPLE-entry',
        value='EXAMPLE.plugin:load', group='sglang.srt.plugins')
    distribution = SimpleNamespace(entry_points=[entrypoint],
        metadata={'Name': 'EXAMPLE-distribution'}, version='EXAMPLE-version')
    monkeypatch.setattr(metadata, 'distributions', lambda **kwargs: iter([distribution]))
    monkeypatch.setattr(metadata.EntryPoint, 'load',
        lambda self: pytest.fail('plugin execution is forbidden'))
    asset = Path(inventory.__file__).with_name('assets').joinpath('plugin_metadata_v1.py.txt').read_bytes()
    exec(compile(asset, 'owned-plugin-metadata', 'exec'),
        {'json': json, 'collect': lambda: deepcopy(source),
         'installation_paths': lambda: ([], [])})
    metadata_raw = capsys.readouterr().out.encode()
    packet = json.loads(metadata_raw)
    entry = packet['value']['entry_points'][0]
    scope = {key: selection['review'][key] for key in plugin_policy.SCOPE}
    approved_entry = {'group': entry['group'], 'name': 'EXAMPLE-entry',
        'value_sha256': entry['value_sha256'],
        'distribution_name_sha256': entry['distribution_name_sha256'],
        'distribution_version_sha256': entry['distribution_version_sha256'],
        'import_source_sha256': 'e'*64}
    approval = {'schema': plugin_policy.APPROVAL_SCHEMA, 'version': version,
        'data_origin': 'EXAMPLE', 'scope': scope,
        'approved_entry_points': [approved_entry] if approved else [],
        **({'approved_supply_files': [{'entrypoint_value_sha256': entry['value_sha256'],
            'distribution_version_sha256': entry['distribution_version_sha256'],
            'module_sha256': 'd'*64, 'module_bytes': 10}]} if approved else {})}
    if not approved:
        approval['empty_set_representation'] = {'environment_value': ',',
            'meaning': 'empty_native_allowed_set'}
    approval_raw = canonical_json(approval)
    installed = recipe['analyze'](packet)
    return env, selection, approval, approval_raw, metadata_raw, installed


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_selected_real_group_and_entrypoint_are_compared_to_approval_without_execution(
        version, tmp_path, monkeypatch, capsys):
    env, selection, approval, approval_raw, metadata_raw, installed = fixture(
        tmp_path, monkeypatch, capsys, version)
    value = plugin_policy.plugin_supply_preflight(env,
        approval_raw=approval_raw, approval_sha256=sha256_hex(approval_raw),
        metadata_raw=metadata_raw, metadata_sha256=sha256_hex(metadata_raw),
        selection_review=selection['review'])
    review = value['review']
    assert value['selection_source_qualified'] and value['installed_loader_source_matches']
    assert review['same_attempt'] and not review['installed_metadata_same_attempt']
    assert review['selected_approved_entry_observed']
    assert not review['unapproved_selection_observed']
    assert review['entrypoint_value_and_version_identity_verified']
    assert review['approved_supply_identity_matches']
    assert not review['actual_entrypoint_module_bytes_verified']
    assert not review['actual_plugin_import_or_hook_verified']
    assert not review['preimport_refusal_effect_verified']
    assert not review['normal_plugin_consumption_verified']
    assert not review['policy_enforcement_verified']
    assert not value['new_plugin_execution'] and not value['whole_check_verified']
    assert 'actual_installed_entrypoint_module_bytes' in review['missing']
    assert 'same_attempt_worker_installed_plugin_metadata' in review['missing']
    group = next(row for row in review['group_returns'] if row['source_qualified'])
    assert group['selected_entries'][0]['approved_entry_present']
    assert review['installed_entry_points'][0]['approved_value_matches']


def test_unapproved_selected_entry_is_preserved_without_claiming_it_executed(
        tmp_path, monkeypatch, capsys):
    env, selection, _, approval_raw, metadata_raw, installed = fixture(
        tmp_path, monkeypatch, capsys, '0.5.23', approved=False)
    value = plugin_policy.plugin_supply_preflight(env,
        approval_raw=approval_raw, approval_sha256=sha256_hex(approval_raw),
        metadata_raw=metadata_raw, metadata_sha256=sha256_hex(metadata_raw),
        selection_review=selection['review'])
    review = value['review']
    assert not review['selected_approved_entry_observed']
    assert review['unapproved_selection_observed']
    assert review['installed_entry_not_approved']
    assert 'unapproved_plugin_selection_return_observed' in review['missing']
    assert not review['policy_enforcement_verified']
    assert not value['whole_check_verified']


def test_selection_without_policy_is_not_approval_and_names_the_missing_input(
        tmp_path, monkeypatch, capsys):
    env, selection, _, _, _, installed = fixture(
        tmp_path, monkeypatch, capsys, '0.5.23')
    review = plugin_policy.review_plugin_supply(version='0.5.23',
        scope={key: selection['review'][key] for key in plugin_policy.SCOPE},
        selection_review=selection['review'], installed_review=installed)
    assert not review['approval_policy_available']
    assert 'approved_plugin_supply_policy' in review['missing']
    assert not review['selected_approved_entry_observed']
    assert not review['unapproved_selection_observed']


@pytest.mark.parametrize('damage', ['approval-scope', 'approval-pin', 'metadata-pin',
    'selection-scope', 'selection-case', 'approval-version'])
def test_wrong_attempt_pin_or_selection_scope_is_rejected(
        damage, tmp_path, monkeypatch, capsys):
    env, selection, approval, approval_raw, metadata_raw, installed = fixture(
        tmp_path, monkeypatch, capsys, '0.5.23')
    approval_pin, metadata_pin = sha256_hex(approval_raw), sha256_hex(metadata_raw)
    if damage == 'approval-scope':
        approval['scope']['attempt_sha256'] = '0'*64
        approval_raw = canonical_json(approval)
        approval_pin = sha256_hex(approval_raw)
    elif damage == 'approval-version':
        approval['version'] = '0.5.22'
        approval_raw = canonical_json(approval)
        approval_pin = sha256_hex(approval_raw)
    elif damage == 'approval-pin':
        approval_raw = approval_raw + b' '
    elif damage == 'metadata-pin':
        metadata_raw = metadata_raw + b' '
    elif damage == 'selection-case':
        selection['review']['case'] = 'configuration_parse_rejection'
    else:
        selection['review']['attempt_sha256'] = '0'*64
    with pytest.raises(ValueError):
        plugin_policy.plugin_supply_preflight(env,
            approval_raw=approval_raw, approval_sha256=approval_pin,
            metadata_raw=metadata_raw, metadata_sha256=metadata_pin,
            selection_review=selection['review'])


def test_selection_evidence_attaches_policy_review_without_promotion(
        tmp_path, monkeypatch, capsys):
    env, selection, approval, approval_raw, metadata_raw, installed = fixture(
        tmp_path, monkeypatch, capsys, '0.5.23')
    p, r, probe, server, _, actor, _, _, _, _ = world(
        tmp_path, monkeypatch, '0.5.23', 'normal_start')
    server.prepare_server_args(ARGS)
    value = plugin_selection.plugin_selection_evidence_inputs(
        envelope(r, probe, actor, p), preparation=p,
        approval=plugin_policy.validate_approval(approval, version='0.5.23',
            scope={key: selection['review'][key] for key in plugin_policy.SCOPE}),
        installed=installed)
    review = value['review']['policy_review']
    assert review['selected_approved_entry_observed']
    assert 'same_attempt_worker_installed_plugin_metadata' in value['review']['missing']
    assert any(row.get('step') == 'plugin-supply-policy-review'
        for row in value['observations']['supply_boot_sessions']['value'])
    assert not value['observations']['supply_boot_violations']['collected']
    assert value['observations']['supply_boot_complete']['value'] is False
    assert not value['new_plugin_execution'] and not value['whole_check_verified']
