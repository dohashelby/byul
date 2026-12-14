"""/37 (vLLM 0.30.0) default_loader: 0.30.0 pin with its `_prepare_weights` 3-value reader.

Review: docs/dev-1/campaign030-lifecycle-v2-review.json (default_loader, decision "reader"). The
fixture files are the installed bytes of both images (tests/fixtures/vllm-<version>/...). Here the
claimed differences are checked by AST, and the reader is exercised on the composite's private base:
it reads a 3-tuple only when the observer's verified default_loader entry carries the 0.30.0 bytes,
records the index name as unobserved, and leaves every other case to the unchanged base reading.
"""
import ast
import hashlib
import inspect
import json
from pathlib import Path
import posixpath
import shutil

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_lifecycle_profiles as profiles
from guard.adapters import vllm_lifecycle_sensor as base8
from guard.collectors import lifecycle

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parent
REVIEW = json.loads((ROOT / 'docs' / 'dev-1' / 'campaign030-lifecycle-v2-review.json').read_bytes())
ENTRY = REVIEW['lifecycle']['modules'][campaign.LOADER]
PATH = 'vllm/model_executor/model_loader/default_loader.py'
SHA030 = '9c9d54b1b650bf5affc924ebb8b8c73711e187ae7486cadd9f737bb1279cc7b8'
SHA031 = 'd17ab54969489de2338bea88190b4af78c8a1f66e866796f612ff554eea3cca9'


def _functions(version):
    raw = (ROOT / 'tests' / 'fixtures' / f'vllm-{version}' / (PATH + '.txt')).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == ENTRY['rows'][version]['sha256']
    tree = ast.parse(raw.decode('utf-8'))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'DefaultModelLoader')
    return {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}


def _returned_names(function):
    values = [n.value for n in ast.walk(function) if isinstance(n, ast.Return) and n.value is not None]
    assert values and all(isinstance(v, ast.Tuple) for v in values)
    return {tuple(e.id for e in v.elts) for v in values}


def test_pin_is_the_reviewed_030_bytes_and_points_are_the_base_points():
    assert campaign.RELEASE030_LOADER_ROWS == {campaign.LOADER: ENTRY['rows']['0.30.0']['sha256']} == {campaign.LOADER: SHA030}
    assert base8.SOURCE_SHA[campaign.LOADER] == ENTRY['rows']['0.31.0']['sha256'] == SHA031  # 0.31.0 pin unchanged
    assert ENTRY['decision'] == 'reader'
    assert set(ENTRY['observation_review']) == set(ENTRY['lifecycle_points'])
    assert {'DefaultModelLoader.' + m for m in base8.POINTS[campaign.LOADER]['DefaultModelLoader']} == set(ENTRY['lifecycle_points'])
    assert campaign.PREPARE_WEIGHTS in base8.WEIGHT_POINTS
    assert ENTRY['reader']['rows_constant'].endswith('.RELEASE030_LOADER_ROWS')
    assert ENTRY['reader']['class'].endswith('.' + campaign.PreparedWeights030Observation.__name__)


def test_return_shape_is_the_only_read_difference():
    old, new = _functions('0.30.0'), _functions('0.31.0')
    # Same parameters at every wrapped point: the positional/keyword reads of the base are the same.
    for name in ('load_weights', '_prepare_weights', '_get_weights_iterator'):
        assert [a.arg for a in old[name].args.args] == [a.arg for a in new[name].args.args]
        assert [a.arg for a in old[name].args.kwonlyargs] == [a.arg for a in new[name].args.kwonlyargs]
    assert [a.arg for a in old['_prepare_weights'].args.args] == [
        'self', 'model_name_or_path', 'subfolder', 'revision', 'fall_back_to_pt', 'allow_patterns_overrides']
    # 0.30.0 returns three values; 0.31.0 appends index_file, which 0.30.0 keeps local.
    assert _returned_names(old['_prepare_weights']) == {('hf_folder', 'hf_weights_files', 'use_safetensors')}
    assert _returned_names(new['_prepare_weights']) == {('hf_folder', 'hf_weights_files', 'use_safetensors', 'index_file')}
    assert 'index_file' in {n.id for n in ast.walk(old['_prepare_weights']) if isinstance(n, ast.Name)}
    # The base reads the prepared fields only from a 4-value return.
    assert 'len(result)==4' in inspect.getsource(base8.Observer.weight_metadata)
    # load_weights: 0.31.0 only adds the mm-encoder-only filter set-up call.
    calls = lambda f: {ast.unparse(n.func) for n in ast.walk(f) if isinstance(n, ast.Call)}
    assert calls(new['load_weights']) - calls(old['load_weights']) == {'self._init_mm_encoder_only_weight_filter'}
    assert calls(old['load_weights']) <= calls(new['load_weights'])


@pytest.fixture
def private_base(tmp_path, monkeypatch):
    def make(profile):
        assets = tmp_path / profile.rsplit('/', 1)[-1]
        lifecycle.prepare_assets(assets, REPOSITORY, profile=profile)
        root = tmp_path / ('guard-lifecycle-' + profile.rsplit('/', 1)[-1])
        shutil.copytree(assets, root)
        monkeypatch.setattr(campaign, 'ROOT', str(root))
        return campaign._private_base(profile)
    return make


def _observer(base, loader_sha):
    observer = object.__new__(base.Observer)  # weight_metadata reads only `modules` and the call chain.
    observer.modules = {} if loader_sha is None else {campaign.LOADER: {'source_sha256': loader_sha, 'code_sha256': 'c' * 64}}
    return observer


def _prepared(observer, result):
    args = (object(), '/models/m', None, 'rev-1', True, None)
    value = observer.weight_metadata(campaign.PREPARE_WEIGHTS, args, {}, result, True)
    profiles.validate_weight_selection({'point': campaign.PREPARE_WEIGHTS, 'phase': 'RETURN',
                                        'metadata': {'weight_selection': value}})
    return value


def _digest(text):
    return hashlib.sha256(posixpath.normpath(text).encode()).hexdigest()


def test_030_composite_reads_the_three_value_return(private_base):
    base = private_base(campaign.CAMPAIGN_030_PROFILE)
    assert base.SOURCE_SHA[campaign.LOADER] == SHA030
    assert base.SOURCE_SHA == profiles.source_hashes(campaign.CAMPAIGN_030_PROFILE)
    assert campaign.PreparedWeights030Observation in inspect.getmro(base.Observer)
    files = ['/models/m/model-00001.safetensors', '/models/m/model-00002.safetensors']
    value = _prepared(_observer(base, SHA030), ('/models/m', list(files), True))
    assert value['prepared_folder_sha256'] == _digest('/models/m')
    assert value['normalized_path_sha256'] == [_digest(f) for f in files]
    assert value['path_count'] == 2 and value['paths_complete'] is True
    assert value['prepared_use_safetensors'] is True
    assert value['prepared_index_name_sha256'] is None  # not returned on 0.30.0: unobserved, not inferred
    assert value['source_model_sha256'] == base.id_sha('/models/m')
    assert value['source_revision_sha256'] == base.id_sha('rev-1')
    assert value['factory_returned_generator'] is None


@pytest.mark.parametrize('loader_sha', [SHA031, None, 'e' * 64])
def test_reader_needs_the_verified_030_module(private_base, loader_sha):
    base = private_base(campaign.CAMPAIGN_030_PROFILE)
    value = _prepared(_observer(base, loader_sha), ('/models/m', ['/models/m/a.safetensors'], True))
    assert (value['prepared_folder_sha256'], value['path_count'], value['prepared_use_safetensors']) == (None, None, None)


def test_other_shapes_keep_the_base_reading(private_base):
    base = private_base(campaign.CAMPAIGN_030_PROFILE)
    observer = _observer(base, SHA030)
    # A 4-value return (not the 0.30.0 shape) is read by the base exactly as before.
    value = _prepared(observer, ('/models/m', ['/models/m/a.safetensors'], True, 'model.safetensors.index.json'))
    assert value['prepared_index_name_sha256'] == base.id_sha('model.safetensors.index.json')
    for result in (('/models/m', ['/models/m/a.safetensors']), ['/models/m', [], True], None):
        assert _prepared(observer, result)['prepared_folder_sha256'] is None
    # Raised call (returned False): nothing is read from the result.
    raised = observer.weight_metadata(campaign.PREPARE_WEIGHTS, (object(), '/models/m'), {}, None, False)
    assert raised['prepared_folder_sha256'] is None
    # Other weight points are untouched by the reader.
    iterator = observer.weight_metadata('DefaultModelLoader._get_weights_iterator', (object(), None), {},
                                        ('/models/m', [], True), True)
    assert iterator['prepared_folder_sha256'] is None


def test_031_composite_and_base_are_unchanged(private_base):
    base = private_base(campaign.CAMPAIGN_031_PROFILE)
    assert base.SOURCE_SHA[campaign.LOADER] == SHA031
    assert campaign.PreparedWeights030Observation not in inspect.getmro(base.Observer)
    value = _prepared(_observer(base, SHA031), ('/models/m', ['/models/m/a.safetensors'], True))
    assert value['prepared_folder_sha256'] is None  # 0.31.0 returns four values; a 3-tuple is not read there
    assert SHA030 not in profiles.source_hashes(campaign.CAMPAIGN_031_PROFILE).values()
