"""0.30.0 lifecycle rows of the /37 composite and the V2 runner consumption pin (requalify-e2a7f4b60bf7).

`docs/dev-1/campaign030-lifecycle-v2-review.json` records, for each base module /25 left without a
0.30.0 row and for the V2 runner observer, the installed bytes of both images (pre-boot export
preboot-88db0972383d, copied to tests/fixtures/vllm-<version>/<path>.txt) and a function-level
comparison. Here every row is recomputed from the fixture bytes and every claimed comparison is
checked by AST (docstrings dropped, positions ignored). A module gets a 0.30.0 row only when the
record decides `row`; `gap` modules keep their 0.31.0 pin, and the V2 observer gets no 0.30.0 pin. The
V2 observer is instead not selected for the reviewed 0.30.0 runner bytes while the V1 runner is selected
(adapter table CONSUMPTION_V2_NOT_TARGETS); every other case keeps the install GAP.
"""
import ast
import hashlib
import json
from pathlib import Path
from types import CodeType, FunctionType, ModuleType

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_consumption_v2_callback as v2
from guard.adapters import vllm_engine_callback_sensor as sensor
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
    readers = {m: e['rows']['0.30.0']['sha256'] for m, e in MODULES.items() if e['decision'] == 'reader'}
    assert {e['decision'] for e in MODULES.values()} <= {'row', 'gap', 'reader'}
    assert campaign.RELEASE030_LIFECYCLE_ROWS == rows
    # default_loader: a 0.30.0 pin only together with its reader (test_campaign030_default_loader_reader).
    assert readers == campaign.RELEASE030_LOADER_ROWS and not gaps
    assert not set(rows) & set(readers)
    assert not set(rows) & set(release.RELEASE_ROWS) and set(rows) <= set(base8.SOURCE_SHA)
    for module, entry in MODULES.items():
        assert base8.SOURCE_SHA[module] == entry['rows']['0.31.0']['sha256']
    table = profiles.source_hashes(campaign.CAMPAIGN_030_PROFILE)
    for module in rows:
        assert table[module] == rows[module]
    for module in readers:
        assert table[module] == readers[module]
    for module in gaps:
        assert table[module] == base8.SOURCE_SHA[module]  # 0.31.0 pin kept: unverified on 0.30.0
    # /38 and the standalone /25 are unchanged.
    assert not set({**rows, **readers}.values()) & set(profiles.source_hashes(campaign.CAMPAIGN_031_PROFILE).values())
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


# ------------------------------------------------------------------ V2 runner per-version selection (2026-12-08)
# The V2 consumption observer is selected only for runner bytes matching its own reviewed pins. The adapter
# table CONSUMPTION_V2_NOT_TARGETS declares the 0.30.0 runner bytes not its target while the V1 runner is
# selected (VLLM_USE_V2_MODEL_RUNNER=0); everything else keeps ENGINE_CALLBACK_INSTALL_UNAVAILABLE.
V2_ENV = 'VLLM_USE_V2_MODEL_RUNNER'
CALLBACK_SECRET = bytes(range(32))


def _runner_module(tmp_path, raw, tag):
    """The runner's two target methods compiled from exact bytes (CPU fake, no vLLM import)."""
    path = tmp_path / f'model_runner_{tag}.py'
    path.write_bytes(raw)
    module = ModuleType(v2.RUNNER)
    module.__file__ = str(path)
    codes = {}

    def visit(code):
        codes[code.co_qualname] = code
        for child in code.co_consts:
            if type(child) is CodeType:
                visit(child)
    visit(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0))
    cls = type('GPUModelRunner', (), {'__module__': v2.RUNNER})
    for point in v2.TARGETS[v2.RUNNER]:
        setattr(cls, point.split('.')[1], FunctionType(codes[point], vars(module)))
    module.GPUModelRunner = cls
    return module


def _install(module):
    rows = []
    callbacks = sensor.EngineCallbacks('a' * 32, CALLBACK_SECRET, rows.append, context_provider=lambda: {'fixture': True},
                                       runner_consumption=True)
    before = dict(vars(module.GPUModelRunner))
    installed = callbacks.instrument(module)
    changed = sorted(name for name in ('add_requests', 'sample') if vars(module.GPUModelRunner)[name] is not before[name])
    return installed, changed, rows


def _runner_gaps(rows):
    detail = hashlib.sha256(v2.RUNNER.encode()).hexdigest()
    return [row['code'] for row in rows if row.get('phase') == 'GAP' and row.get('detail_sha256') == detail]


def test_not_target_table_is_the_reviewed_030_runner_bytes():
    entry = REVIEW['consumption_v2']
    table = sensor.CONSUMPTION_V2_NOT_TARGETS
    assert set(table) == {v2.RUNNER}
    rows = table[v2.RUNNER]
    assert set(rows) == {entry['rows']['0.30.0']['sha256']}
    row = rows[entry['rows']['0.30.0']['sha256']]
    assert row['version'] == '0.30.0' and row['size'] == entry['rows']['0.30.0']['size']
    assert row['runner_env'] == (V2_ENV, '0') and V2_ENV + '=0' in entry['runner_path']['selection']
    assert entry['selection']['table'] == 'guard.adapters.vllm_engine_callback_sensor.CONSUMPTION_V2_NOT_TARGETS'
    # A declaration is never a pin: the observer's own pins and the 0.31.0 row stay as reviewed.
    pins = v2.ConsumptionV2Observer.sources[v2.RUNNER]
    pins = (pins,) if type(pins) is str else pins
    assert not set(rows) & set(pins) and entry['rows']['0.31.0']['sha256'] in pins
    # The selection the row relies on: both images parse the variable with maybe_convert_bool ('0' -> False).
    for version in VERSIONS:
        text = _raw(version, 'vllm/envs.py').decode('utf-8')
        assert '"VLLM_USE_V2_MODEL_RUNNER": lambda: maybe_convert_bool(' in text
        assert 'return bool(int(value))' in text


def test_030_runner_is_not_selected_under_the_v1_runner_with_no_gap(tmp_path, monkeypatch):
    monkeypatch.setenv(V2_ENV, '0')
    module = _runner_module(tmp_path, _raw('0.30.0', 'vllm/v1/worker/gpu/model_runner.py'), '030')
    installed, changed, rows = _install(module)
    assert installed is False and changed == [] and _runner_gaps(rows) == []


@pytest.mark.parametrize('value', [None, '1', '', 'true'])
def test_030_runner_keeps_the_install_gap_when_the_v2_runner_may_run(tmp_path, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(V2_ENV, raising=False)
    else:
        monkeypatch.setenv(V2_ENV, value)
    module = _runner_module(tmp_path, _raw('0.30.0', 'vllm/v1/worker/gpu/model_runner.py'), '030')
    installed, changed, rows = _install(module)
    assert installed is False and changed == []
    assert _runner_gaps(rows) == ['ENGINE_CALLBACK_INSTALL_UNAVAILABLE']


@pytest.mark.parametrize('value', [None, '0', '1'])
def test_031_runner_pin_is_still_wrapped_whatever_the_runner_selection(tmp_path, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(V2_ENV, raising=False)
    else:
        monkeypatch.setenv(V2_ENV, value)
    module = _runner_module(tmp_path, _raw('0.31.0', 'vllm/v1/worker/gpu/model_runner.py'), '031')
    installed, changed, rows = _install(module)
    assert installed is True and changed == ['add_requests', 'sample'] and _runner_gaps(rows) == []


def test_undeclared_runner_bytes_keep_the_install_gap_under_the_v1_runner(tmp_path, monkeypatch):
    monkeypatch.setenv(V2_ENV, '0')
    raw = _raw('0.30.0', 'vllm/v1/worker/gpu/model_runner.py') + b'\n'
    module = _runner_module(tmp_path, raw, 'other')
    installed, changed, rows = _install(module)
    assert installed is False and changed == []
    assert _runner_gaps(rows) == ['ENGINE_CALLBACK_INSTALL_UNAVAILABLE']


def test_not_target_applies_only_when_the_observer_pins_do_not_match(tmp_path, monkeypatch):
    monkeypatch.setenv(V2_ENV, '0')
    module = _runner_module(tmp_path, _raw('0.30.0', 'vllm/v1/worker/gpu/model_runner.py'), '030')
    assert sensor.consumption_v2_not_target(module, v2.SOURCES) is True
    # The scoped variant's sources already match these bytes: it is selected and wraps as before.
    assert sensor.consumption_v2_not_target(module, candidate_sources(v2.SOURCES, v2.TARGETS)) is False
    other = ModuleType('vllm.v1.worker.gpu_model_runner')
    other.__file__ = module.__file__
    assert sensor.consumption_v2_not_target(other, v2.SOURCES) is False
