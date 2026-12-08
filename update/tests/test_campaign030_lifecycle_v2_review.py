"""0.30.0 lifecycle rows of the /37 composite and the V2 runner consumption pin (requalify-e2a7f4b60bf7).

`docs/dev-1/campaign030-lifecycle-v2-review.json` records, for each base module /25 left without a
0.30.0 row and for the V2 runner observer, the installed bytes of both images (pre-boot export
preboot-88db0972383d, copied to tests/fixtures/vllm-<version>/<path>.txt) and a function-level
comparison. Here every row is recomputed from the fixture bytes and every claimed comparison is
checked by AST (docstrings dropped, positions ignored). A module gets a 0.30.0 row only when the
record decides `row`; `gap` modules keep their 0.31.0 pin, and the V2 observer gets no 0.30.0 pin.
"""
import ast
import hashlib
import json
from pathlib import Path

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_consumption_v2_callback as v2
from guard.adapters import vllm_lifecycle_profiles as profiles
from guard.adapters import vllm_lifecycle_release_sensor as release
from guard.adapters import vllm_lifecycle_sensor as base8
from guard.adapters import vllm_output_delivery_sensor as delivery
from guard.adapters.vllm_observer_pin_rows import candidate_sources
from guard.collectors import sensor_chain

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests' / 'fixtures'
REVIEW = json.loads((ROOT / 'docs' / 'dev-1' / 'campaign030-lifecycle-v2-review.json').read_bytes())
VERSIONS = ('0.30.0', '0.31.0')
MODULES = REVIEW['lifecycle']['modules']
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _raw(version, path):
    return (FIXTURES / f'vllm-{version}' / (path + '.txt')).read_bytes()


def _strip_docstrings(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, *_SCOPES)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                node.body = node.body[1:] or [ast.Pass()]
    return tree


def _tree(version, path):
    return _strip_docstrings(ast.parse(_raw(version, path).decode('utf-8')))


def _scopes(tree):
    out = {}

    def walk(body, prefix):
        for node in body:
            if isinstance(node, _SCOPES):
                out[prefix + node.name] = node
                walk(node.body, prefix + node.name + '.')
    walk(tree.body, '')
    return out


def _dump(node):
    return ast.dump(node, include_attributes=False)


def _function_dumps(path, qualname):
    found = {}
    for version in VERSIONS:
        node = _scopes(_tree(version, path)).get(qualname)
        assert node is not None, f'{qualname} missing in {version}'
        found[version] = _dump(node)
    return found


ENTRIES = [(name, entry) for name, entry in MODULES.items()] + [(REVIEW['consumption_v2']['module'], REVIEW['consumption_v2'])]


def test_review_header():
    assert REVIEW['schema'] == 'guard-campaign030-lifecycle-v2-review/1'
    assert REVIEW['lifecycle']['composite'] == campaign.CAMPAIGN_030_PROFILE
    assert set(REVIEW['sources']) == set(VERSIONS)


@pytest.mark.parametrize('module,entry', ENTRIES, ids=[name for name, _ in ENTRIES])
def test_rows_are_the_installed_fixture_bytes(module, entry):
    assert entry['path'] == module.replace('.', '/') + '.py'
    for version in VERSIONS:
        raw = _raw(version, entry['path'])
        row = entry['rows'][version]
        assert hashlib.sha256(raw).hexdigest() == row['sha256'] and len(raw) == row['size']
        record = json.loads((FIXTURES / f'vllm-{version}' / 'PROVENANCE.json').read_bytes())['files'][entry['path'] + '.txt']
        assert record['source'] == entry['path'] and record['sha256'] == row['sha256']


@pytest.mark.parametrize('module,entry', ENTRIES, ids=[name for name, _ in ENTRIES])
def test_claimed_function_comparisons_hold(module, entry):
    for qualname in entry['same_functions']:
        dumps = _function_dumps(entry['path'], qualname)
        assert dumps['0.30.0'] == dumps['0.31.0'], f'{qualname} differs'
    for qualname in entry['different_functions']:
        dumps = _function_dumps(entry['path'], qualname)
        assert dumps['0.30.0'] != dumps['0.31.0'], f'{qualname} is the same'
    if 'module_code_same' in entry:
        same = _dump(_tree('0.30.0', entry['path'])) == _dump(_tree('0.31.0', entry['path']))
        assert same is entry['module_code_same']


@pytest.mark.parametrize('module', sorted(MODULES))
def test_lifecycle_points_are_the_composite_wrap_points(module):
    entry = MODULES[module]
    points = sensor_chain.lifecycle_wrap_points(campaign.CAMPAIGN_030_PROFILE).get(module, frozenset())
    assert points == frozenset(entry['lifecycle_points'])
    assert module != delivery.MODULE
    # Every wrapped point is among the compared functions; a row needs all of them the same.
    assert set(entry['lifecycle_points']) <= set(entry['same_functions']) | set(entry['different_functions'])
    if entry['decision'] == 'row':
        assert not set(entry['lifecycle_points']) & set(entry['different_functions'])


def test_kv_coordinator_single_type_managers_differ_only_in_the_dcp_keyword():
    path = MODULES['vllm.v1.core.kv_cache_coordinator']['path']
    found = {}
    for version in VERSIONS:
        init = _scopes(_tree(version, path))['KVCacheCoordinator.__init__']
        assigns = [node for node in ast.walk(init) if isinstance(node, ast.Assign)
                   and any(isinstance(t, ast.Attribute) and t.attr == 'single_type_managers' for t in node.targets)]
        assert len(assigns) == 1
        call = assigns[0].value.args[0].elt
        assert isinstance(call, ast.Call) and call.func.id == 'get_manager_for_kv_cache_spec'
        keywords = {k.arg: _dump(k.value) for k in call.keywords}
        found[version] = (keywords.pop('dcp_world_size'), keywords, _dump(assigns[0].value.args[0].generators[0]))
    assert found['0.30.0'][1:] == found['0.31.0'][1:]
    assert found['0.30.0'][0] != found['0.31.0'][0]


def test_rows_enter_only_the_030_composite():
    rows = {m: e['rows']['0.30.0']['sha256'] for m, e in MODULES.items() if e['decision'] == 'row'}
    gaps = {m for m, e in MODULES.items() if e['decision'] == 'gap'}
    assert campaign.RELEASE030_LIFECYCLE_ROWS == rows
    assert gaps == {'vllm.model_executor.model_loader.default_loader'}
    assert not set(rows) & set(release.RELEASE_ROWS) and set(rows) <= set(base8.SOURCE_SHA)
    for module, entry in MODULES.items():
        assert base8.SOURCE_SHA[module] == entry['rows']['0.31.0']['sha256']
    table = profiles.source_hashes(campaign.CAMPAIGN_030_PROFILE)
    for module in rows:
        assert table[module] == rows[module]
    for module in gaps:
        assert table[module] == base8.SOURCE_SHA[module]  # 0.31.0 pin kept: unverified on 0.30.0
    # /38 and the standalone /25 are unchanged.
    assert not set(rows.values()) & set(profiles.source_hashes(campaign.CAMPAIGN_031_PROFILE).values())
    assert release.source_rows(base8.SOURCE_SHA) == {**base8.SOURCE_SHA, **release.RELEASE_ROWS}


def test_v2_runner_has_no_030_pin():
    entry = REVIEW['consumption_v2']
    assert entry['module'] == v2.RUNNER and set(entry['points']) == set(v2.TARGETS[v2.RUNNER])
    assert set(entry['different_functions']) == set(v2.TARGETS[v2.RUNNER]) and entry['decision'] == 'gap'
    assert v2.SOURCES[v2.RUNNER] == entry['rows']['0.31.0']['sha256']
    # The unscoped observer (the one the requalify chain installs) keeps only the 0.31.0 pin.
    pins = v2.ConsumptionV2Observer.sources[v2.RUNNER]
    pins = (pins,) if type(pins) is str else pins
    assert entry['rows']['0.30.0']['sha256'] not in pins
    # Pre-existing, not changed here: the scoped variant takes candidate_sources, which adds the
    # decision-31 image_pin ROWS row of this module (the 0.30.0 bytes) unconditionally.
    scoped = candidate_sources(v2.SOURCES, v2.TARGETS)[v2.RUNNER]
    assert entry['rows']['0.30.0']['sha256'] in scoped
