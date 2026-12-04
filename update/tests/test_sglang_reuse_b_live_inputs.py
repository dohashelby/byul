"""EXAMPLE native callback -> closed parser -> supply correspondence."""
from copy import deepcopy
import hashlib
import json
import types

import pytest

from guard.adapters import sglang_initialization_sensor as sensor
from guard.adapters import sglang_initialization_recording as parser
from guard.adapters.sglang_initialization_preparation import candidate_session
from guard.adapters.sglang_serving_sources import source_profile
from guard.adapters.sglang_supply_input_snapshot import sglang_reuse_b_analyze_live_inputs, ARCHITECTURE
from tests.test_sglang_initialization_sensor import base, load, MODEL_MODULE, MODEL, SCHEDULER
from tests.test_sglang_initialization_recording import packets, wire


def sglang_reuse_b_capture(tmp_path, monkeypatch, version):
    prepared = candidate_session(version)[2]
    candidate, observer, observed = base(version)
    config = types.SimpleNamespace(trust_remote_code=False,
        hf_config=types.SimpleNamespace(architectures=[ARCHITECTURE]))
    selected = type(ARCHITECTURE, (), {'__module__': 'sglang.srt.models.qwen2_5_vl'})
    raw = MODEL.replace(b'self.model = object()', b'self.model = SELECTED()').replace(
        b'self.startup_weight_load = None', b'self.startup_weight_load = None\n        self.model_config = CONFIG')
    model = load(candidate, observer, tmp_path/'model.py', MODEL_MODULE, raw, SELECTED=selected, CONFIG=config)
    scheduler = load(candidate, observer, tmp_path/'scheduler.py', sensor.SCHEDULER, SCHEDULER,
                     ModelRunner=model.ModelRunner, PRIVATE=object())
    scheduler.run_scheduler_process(None, None, 0, 0, 0, None)
    from tests.test_sglang_initialization_sensor import TOKEN_MODULE, TOKENIZER
    token_module = load(candidate, observer, tmp_path/'tokenizer-live.py', TOKEN_MODULE, TOKENIZER)
    manager = token_module.TokenizerManager()
    manager.tokenizer = types.SimpleNamespace(chat_template='EXAMPLE-private-template')
    manager.is_ready()
    # Only the synthetic code is pinned for this callback/parser contract test.
    # Official source bytes and runtime qualification are not claimed.
    profile = deepcopy(source_profile(version))
    for name in (MODEL_MODULE, sensor.SCHEDULER, TOKEN_MODULE):
        profile['sources'][name.replace('.', '/')+'.py']['sha256'] = candidate.SOURCE_SHA[name]
    monkeypatch.setattr(parser, 'source_profile', lambda version: deepcopy(profile))
    _, summary = parser.parse_recording(wire([packets(prepared)[0], *observed, ('END', {'reason': 'SEALED'})]), prepared)
    assert summary['physical_process_binding_verified'] is False and summary['gaps'] == []
    summary['physical_process_binding_verified'] = True  # explicit EXAMPLE transport fixture
    return {'schema': 'guard-bound-candidate-initialization-collection/1', 'environment_ref': {'id': 'ENV-EXAMPLE'},
        'target_sha256': 'a'*64, 'container_identity_stable': True,
        'projection': {'component': 'stages', 'sealed_observer_files_collected': True,
            'all_current_process_contexts_verified': True, 'recordings': [{'summary': summary, 'sha256': 'b'*64}]}}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('check_id', ['SUP-05', 'SUP-09', 'SUP-11'])
def test_live_worker_metadata_joins_without_upgrading_file_or_code_consumption(tmp_path, monkeypatch, version, check_id):
    capture = sglang_reuse_b_capture(tmp_path, monkeypatch, version)
    result = sglang_reuse_b_analyze_live_inputs(capture, 'a'*64,
        environment_ref={'id': 'ENV-EXAMPLE'}, check_id=check_id)
    row, = result['observations']
    assert row['config_file_consumption_verified'] is row['class_source_bytes_consumed_verified'] is False
    assert row['template_rendering_verified'] is result['whole_scope_complete'] is False
    if check_id == 'SUP-05': assert row['expected_architecture_metadata_matches'] is True
    if check_id == 'SUP-09': assert row['expected_model_class_metadata_matches'] is True
    if check_id == 'SUP-11': assert row['python_flags']['optimize'] == 0


@pytest.mark.parametrize('damage', ['physical', 'source', 'rank', 'model', 'missing-sample'])
def test_live_worker_sample_cannot_cross_missing_source_or_rank(tmp_path, monkeypatch, damage):
    capture = sglang_reuse_b_capture(tmp_path, monkeypatch, '0.5.23')
    summary = capture['projection']['recordings'][0]['summary']
    call = next(c for c in summary['calls'] if c['point'] == 'ModelRunner.load_model')
    if damage == 'physical': summary['physical_process_binding_verified'] = False
    if damage == 'source': call['source_pair_verified'] = False
    if damage == 'rank': call['tp_rank'] = None
    if damage == 'model': call['state_after']['model_present'] = False
    if damage == 'missing-sample': summary['live_input_metadata'] = []
    result = sglang_reuse_b_analyze_live_inputs(capture, 'a'*64,
        environment_ref={'id': 'ENV-EXAMPLE'}, check_id='SUP-11')
    assert result['observations'] == [] and result['gaps']


def test_live_sample_rejects_cross_target_even_with_matching_process(tmp_path, monkeypatch):
    capture = sglang_reuse_b_capture(tmp_path, monkeypatch, '0.5.23')
    with pytest.raises(ValueError, match='BINDING_UNVERIFIED'):
        sglang_reuse_b_analyze_live_inputs(capture, 'f'*64,
            environment_ref={'id': 'ENV-EXAMPLE'}, check_id='SUP-11')


@pytest.mark.parametrize('check_id,field', [('SUP-05', 'config_architectures_sha256'),
    ('SUP-09', 'model_class_qualname_sha256'), ('SUP-13', 'tokenizer_template_sha256')])
def test_sample_with_null_selected_field_keeps_missing_metadata(tmp_path, monkeypatch, check_id, field):
    capture = sglang_reuse_b_capture(tmp_path, monkeypatch, '0.5.23')
    for row in capture['projection']['recordings'][0]['summary']['live_input_metadata']:
        row[field] = None
    result = sglang_reuse_b_analyze_live_inputs(capture, 'a'*64,
        environment_ref={'id': 'ENV-EXAMPLE'}, check_id=check_id)
    assert result['sample_observed'] is True and result['metadata_observed'] is False
    assert result['gaps'] == ['live_input_sample_present_but_selected_metadata_unavailable']


def test_metadata_never_evaluates_template_or_model_properties():
    from guard.adapters import sglang_request_identity_sensor as helper
    class Private:
        @property
        def __dict__(self): pytest.fail('private dictionary descriptor executed')
        @property
        def model(self): pytest.fail('model descriptor executed')
        @property
        def tokenizer(self): pytest.fail('tokenizer descriptor executed')
    sample = sensor.sglang_reuse_b_input_metadata(helper, Private())
    assert sample['tokenizer_template_sha256'] is sample['model_class_module_sha256'] is None


def test_selected_tokenizer_template_is_hashed_without_rendering():
    from guard.adapters import sglang_request_identity_sensor as helper
    owner = types.SimpleNamespace(tokenizer=types.SimpleNamespace(chat_template='EXAMPLE-private-template'))
    sample = sensor.sglang_reuse_b_input_metadata(helper, owner)
    assert sample['tokenizer_template_sha256'] == hashlib.sha256(b'EXAMPLE-private-template').hexdigest()
    assert 'EXAMPLE-private-template' not in json.dumps(sample)


def test_template_live_metadata_keeps_rendering_and_file_consumption_separate(tmp_path, monkeypatch):
    from tests.test_sglang_initialization_sensor import TOKEN_MODULE, TOKENIZER
    candidate, observer, observed = base('0.5.23')
    tokenizer = load(candidate, observer, tmp_path/'tokenizer.py', TOKEN_MODULE, TOKENIZER)
    manager = tokenizer.TokenizerManager()
    manager.tokenizer = types.SimpleNamespace(chat_template='EXAMPLE-private-template')
    assert manager.is_ready() is False
    prepared = candidate_session('0.5.23')[2]
    profile = deepcopy(source_profile('0.5.23'))
    profile['sources'][TOKEN_MODULE.replace('.', '/')+'.py']['sha256'] = candidate.SOURCE_SHA[TOKEN_MODULE]
    monkeypatch.setattr(parser, 'source_profile', lambda version: deepcopy(profile))
    _, summary = parser.parse_recording(wire([packets(prepared)[0], *observed, ('END', {'reason': 'SEALED'})]), prepared)
    summary['physical_process_binding_verified'] = True
    capture = {'schema': 'guard-bound-candidate-initialization-collection/1',
        'environment_ref': {'id': 'ENV-EXAMPLE'}, 'target_sha256': 'a'*64, 'container_identity_stable': True,
        'projection': {'component': 'stages', 'sealed_observer_files_collected': True,
            'all_current_process_contexts_verified': True, 'recordings': [{'summary': summary, 'sha256': 'b'*64}]}}
    result = sglang_reuse_b_analyze_live_inputs(capture, 'a'*64,
        environment_ref={'id': 'ENV-EXAMPLE'}, check_id='SUP-13')
    sample, = result['observations']
    assert sample['selected_tokenizer_template_sha256'] == hashlib.sha256(b'EXAMPLE-private-template').hexdigest()
    assert sample['template_rendering_verified'] is sample['config_file_consumption_verified'] is False


@pytest.mark.parametrize('fail_native', [False, True])
def test_optional_supply_consumer_retains_existing_scope_and_reports_native_gap(tmp_path, monkeypatch, fail_native):
    from guard.executors import kubernetes_supply_input_snapshot as product
    from guard.models import canonical_json, sha256_hex, DataOrigin
    from tests.test_sglang_supply_load import world
    from tests.test_sglang_record_consumers import PACK
    env, target, prepared, _, runner, _ = world(tmp_path, '0.5.23')
    expected = {'bytes': 1373, 'sha256': 'c'*64}
    target['comparison_config']['launch']['model_config_input'] = {'inventory_sha256': env.model.inventory_sha256, **expected}
    target_path = tmp_path/'normal-target.json'; target_path.write_bytes(canonical_json(target))
    raw = canonical_json(prepared); prepared_path = tmp_path/(sha256_hex(raw)+'.json'); prepared_path.write_bytes(raw)
    cfg = {'normal_supply_input_snapshot_only': True, 'target': str(target_path), 'prepared': str(prepared_path)}
    from guard.adapters.sglang_initialization_collection import contract
    from guard.adapters.sglang_supply_input_snapshot import sglang_reuse_b_live_input_contract
    startup = contract(env, prepared, 'stages', 'read')
    strategy = {'reader': 'EXAMPLE-readonly-config-reader', 'config': expected,
        'startup_collection': startup, 'startup_prepared_sha256': sha256_hex(canonical_json(prepared)),
        'startup_inputs': sglang_reuse_b_live_input_contract(env, 'SUP-05')}
    def wrapped_runner(argv, **kw):
        if argv[-1] == strategy['reader']:
            return {'returncode': 0, 'stdout_bytes': canonical_json({'schema': 'guard-sglang-supply-input-snapshot/1',
                'value': {**expected, 'expected_architecture': True, 'auto_map_present': False}}),
                'capture': {'complete': True}}
        if fail_native and argv[-1] == startup['reader_source']:
            raise RuntimeError('EXAMPLE-private-native-reader-error')
        return runner(argv, **kw)
    from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
    transport = KubernetesHTTP(target, env, duration=150, runner=wrapped_runner, profile=REQUEST_BINDING_PROFILE)
    obj = product.KubernetesSupplyInputSnapshotExecutor(cfg, runner=wrapped_runner,
        expected_target_sha256=sha256_hex(canonical_json(target)))
    # Mount/launch declaration gates have their existing separate tests. This
    # branch uses the real closed source/asset/process collection over EXAMPLE IO.
    monkeypatch.setattr(obj, 'prepared_declaration', lambda *a: strategy)
    monkeypatch.setattr(obj, 'target_inputs', lambda *a, **k: (target, transport))
    monkeypatch.setattr(obj, '_owned_launch', lambda *a: None)
    draft = obj.run(PACK.checks['SUP-05'], env, {}, None, tmp_path/'optional-consumer')
    document = json.loads(draft.artifacts[0].path.read_bytes())
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations['supply_boot_complete'].value is False
    if fail_native:
        assert document['observation'] is None
        assert document['diagnostic'] == 'SUPPLY_INPUT_SNAPSHOT_UNAVAILABLE'
    else:
        assert document['observation']['startup_inputs']['metadata_observed'] is False
        assert 'source_bound_live_input_metadata_unobserved' in document['missing']
    assert 'EXAMPLE-private-native-reader-error' not in repr(document)


@pytest.mark.parametrize('fail_native', [False, True])
def test_template_consumer_optional_connection_preserves_rendering_gap(tmp_path, monkeypatch, fail_native):
    from guard.executors import kubernetes_model_template_snapshot as product
    from guard.models import canonical_json, ExecStatus
    from tests.builders import environment
    from tests.test_sglang_record_consumers import PACK
    capture = sglang_reuse_b_capture(tmp_path, monkeypatch, '0.5.23')
    env = environment()
    capture['environment_ref'] = env.ref().model_dump(mode='json')
    prepared_path = tmp_path/'EXAMPLE-template-session.json'
    prepared_path.write_bytes(canonical_json({'session': 'EXAMPLE'}))
    binding = 'c'*64
    capture['binding_sha256'] = binding
    observed_template = hashlib.sha256(b'EXAMPLE-private-template').hexdigest()
    expected = {name: {'bytes': 10, 'sha256': 'd'*64} for name in product.FILES}
    actual = {'schema': 'guard-model-template-inventory/1', 'files': {
        name: {**row, 'template_text_sha256': observed_template} for name, row in expected.items()}}
    source_profile, asset_reader, model_reader = object(), object(), object()
    def captured(transport, reader, **kw):
        if reader is model_reader:
            return {'inventory': actual, 'inventory_sha256': 'e'*64, 'binding_sha256': binding}
        return {'inventory': {}, 'inventory_sha256': 'e'*64, 'binding_sha256': binding}
    monkeypatch.setattr(product, 'capture', captured)
    def native(*args, **kw):
        if fail_native: raise RuntimeError('EXAMPLE-private-native-error')
        return capture
    monkeypatch.setattr(product, 'collect', native)
    strategy = {'source_profile': source_profile, 'source_group': 'EXAMPLE',
        'assess_inventory': lambda *args: {'source_groups': {'EXAMPLE': {'source_bytes_match': True}}},
        'bootstrap_assets': {'reader': asset_reader, 'assess': lambda *args: {}}, 'model_reader': model_reader,
        'startup_inputs': {'collection': lambda prepared: {}, 'analyze': lambda c, target: sglang_reuse_b_analyze_live_inputs(
            c, target, environment_ref=env.ref().model_dump(mode='json'), check_id='SUP-13')}}
    transport = types.SimpleNamespace(target_sha256='a'*64, injected=True, report=lambda: {'cleanup_errors': []})
    obj = product.KubernetesModelTemplateSnapshotExecutor({'prepared': str(prepared_path)})
    monkeypatch.setattr(obj, '_configure', lambda *args: (tmp_path/'unused-target.json', strategy))
    monkeypatch.setattr(obj, '_bound_target', lambda *args: ({}, transport, expected))
    monkeypatch.setattr(obj, '_verify_mount', lambda *args: None)
    # This fixture isolates the optional collector connection; mount/source
    # gates are explicit EXAMPLE inputs and never treated as measured evidence.
    output = tmp_path/'template-consumer'; output.mkdir()
    draft = obj.run(PACK.checks['SUP-13'], env, {'forbidden_template_attributes': ['__class__']}, None, output)
    document = json.loads(draft.artifacts[0].path.read_bytes())
    assert document['normal_rendering_verified'] is False
    assert draft.observations['template_sandbox_scope_complete'].value is False
    if fail_native:
        assert draft.status == ExecStatus.ABORTED
        assert document['model_files_verified'] is False
    else:
        row, = document['provenance']['startup_inputs']['observations']
        assert row['selected_template_matches_declared_text'] is True
        assert row['template_rendering_verified'] is False
    assert 'EXAMPLE-private-native-error' not in repr(document)


@pytest.mark.parametrize('damage', ['orphan', 'flags', 'raw-template', 'duplicate', 'source-bool'])
def test_closed_input_sample_rejects_unpaired_or_unbounded_values(damage):
    prepared = candidate_session('0.5.23')[2]
    events = packets(prepared)
    payload = {'point': 'ModelRunner.load_model', 'source_module': MODEL_MODULE,
        'source_verified': True, 'operation': 4,
        **sensor.sglang_reuse_b_input_metadata(__import__(
            'guard.adapters.sglang_request_identity_sensor', fromlist=['_fields']), None)}
    if damage == 'orphan': payload['operation'] = 99
    if damage == 'flags': payload['python_flags']['optimize'] = True
    if damage == 'raw-template': payload['tokenizer_template_sha256'] = 'EXAMPLE-private-template'
    if damage == 'source-bool': payload['source_verified'] = 1
    events.insert(10, ('SG_INIT_INPUTS', payload))
    if damage == 'duplicate': events.insert(11, ('SG_INIT_INPUTS', deepcopy(payload)))
    with pytest.raises(ValueError, match='SGLANG_INITIALIZATION_INPUTS_INVALID'):
        parser.parse_recording(wire(events), prepared)
