"""Real local stdlib read, separate from owned source fixtures and engine use."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import plugin_environment as environment
from guard_sglang.native_b import plugin_environment_collection as subject
from test_native_b_plugin_environment import setup, typed_unsupported_wire


def projected(tmp_path, monkeypatch, version, damage=None):
    em, pm, base, bsource, hm, hsource, ctx, scope, env, pol, pack, read, calls = setup(tmp_path, version)
    monkeypatch.setenv('SGLANG_PLUGINS', 'OWN-normal')
    selected = sha256_hex(canonical_json({'SGLANG_PLUGINS':'OWN-normal'}))
    with tempfile.TemporaryDirectory(prefix='owned-b131-') as directory:
        native = environment.plugin_environment_contract(version=version, session='a'*32,
            directory=directory if os.name == 'posix' else '/owned-not-executed', expected_context=ctx, **scope)
        config = native['config']; config_raw = native['config_raw']
        contract = subject.plugin_environment_collection_contract(config_raw=config_raw,
            config_sha256=sha256_hex(config_raw))
        if os.name == 'posix':
            handle = environment.raw.install(config, em, pm, base_module=base, base_source=bsource,
                journal_helper=hm, journal_helper_source=hsource, source_reader=read, observer_source=native['source'])
            pm.load_plugins_by_group('sglang.srt.plugins'); handle.close()
            result = subprocess.run([sys.executable, '-I', '-B', '-'],
                input=contract['reader_source'].encode(), capture_output=True, timeout=20)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            capture = result.stdout
        else:
            # The actual reader must retain the original platform gate.
            result = subprocess.run([sys.executable, '-I', '-B', '-'],
                input=contract['reader_source'].encode(), capture_output=True, timeout=20)
            assert result.returncode != 0 and b'READ_REQUIRES_POSIX' in result.stderr
            original, metadata = typed_unsupported_wire(native, selected)
            capture = canonical_json({'schema': subject.SCHEMA, 'config_sha256': contract['config_sha256'],
                'journal_b64': base64.b64encode(original).decode(), 'collector_packet': metadata})
        packet = json.loads(capture)
        selection = {'environment_ref':env.ref().model_dump(mode='json'), 'target_sha256':scope['target_sha256'],
            'binding_sha256':scope['binding_sha256'], 'capture_attempt_sha256':scope['attempt_sha256'],
            'selected_policy_sha256':scope['policy_sha256'], 'normal_launch_plan_sha256':scope['normal_launch_plan_sha256'],
            'selected_environment_sha256':selected}
        old_envelope = {'source_before':native['source_pins'], 'source_after':native['source_pins'],
            'actor_before':ctx, 'actor_after':ctx, 'binding_before_sha256':scope['binding_sha256'],
            'binding_after_sha256':scope['binding_sha256'],
            'transport_report':{'capture_complete':True, 'collection_gap':False, 'cleanup_errors':[]}}
        values = dict(config_raw=config_raw, config_sha256=contract['config_sha256'], capture_raw=capture,
            capture_sha256=sha256_hex(capture), reader_source_sha256=contract['reader_source_sha256'],
            **{k: old_envelope[k] for k in ('source_before', 'source_after', 'actor_before', 'actor_after',
                'binding_before_sha256', 'binding_after_sha256', 'transport_report')}, **selection)
        if damage == 'source': values['source_after'] = {**values['source_after'], 'plugins':'0'*64}
        elif damage == 'binding': values['binding_after_sha256'] = '0'*64
        elif damage == 'reader': values['reader_source_sha256'] = '0'*64
        elif damage == 'hash': values['capture_sha256'] = '0'*64
        elif damage == 'transport': values['transport_report'] = {**values['transport_report'], 'capture_complete':False}
        elif damage == 'config': packet['config_sha256'] = '0'*64
        elif damage == 'encoding': packet['journal_b64'] = '!!'
        elif damage == 'extra': packet['extra'] = None
        elif damage == 'mode': packet['collector_packet']['file_identity'][3] = 0o100644
        if damage in ('config', 'encoding', 'extra', 'mode'):
            values['capture_raw'] = canonical_json(packet); values['capture_sha256'] = sha256_hex(values['capture_raw'])
        value = subject.project_plugin_environment_collection(**values)
        return value, env, pol, pack


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_fixed_reader_and_existing_consumer_round_trip_without_engine_import(version, tmp_path, monkeypatch):
    value, env, pol, pack = projected(tmp_path, monkeypatch, version)
    ex = environment.PluginEnvironmentOriginalExecutor(**value['executor_inputs'])
    review = ex.prepare(pack.checks['SUP-10'], env, {})
    assert review == value['review'] and not value['whole_check_verified']
    public, private = ex._payloads(review)
    selection = {k: ex.inputs[k] for k in ('environment_ref', 'target_sha256', 'binding_sha256',
        'capture_attempt_sha256', 'selected_policy_sha256', 'normal_launch_plan_sha256', 'selected_environment_sha256')}
    restored = environment.plugin_environment_original_factory(manifest_sha256=sha256_hex(public[ex.artifact_name]),
        payloads={**public, **private}, **selection)
    assert restored.prepare(pack.checks['SUP-10'], env, {}) == review
    assert value['capture_sha256'] == sha256_hex(value['capture_raw'])


@pytest.mark.parametrize('damage', ['source', 'binding', 'reader', 'hash', 'transport', 'config', 'encoding', 'extra', 'mode'])
def test_wrong_original_or_audit_is_never_filled_from_recipe(damage, tmp_path, monkeypatch):
    if damage in ('binding', 'transport'):
        value, _, _, _ = projected(tmp_path, monkeypatch, '0.5.23', damage)
        assert not value['review']['analysis_available']
        assert not any(r['eligible_native_input_read'] for r in value['review']['analysis']['reads'])
        assert value['review']['analysis']['missing'] and value['capture_raw']
        assert not value['whole_check_verified']
    else:
        with pytest.raises(ValueError): projected(tmp_path, monkeypatch, '0.5.23', damage)


@pytest.mark.parametrize('value', [[], {}, {'schema':'wrong'}])
def test_missing_config_rejects_cleanly(value):
    raw = canonical_json(value)
    with pytest.raises(ValueError):
        subject.plugin_environment_collection_contract(config_raw=raw, config_sha256=sha256_hex(raw))
