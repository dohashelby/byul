"""Both-release EXAMPLE B source originals -> unchanged OBS-03 Guard graph."""
from copy import deepcopy
import json
from pathlib import Path
import pytest

from guard.models import canonical_json, sha256_hex, load_pack
from tests.builders import ROOT
import test_native_c_log_file_reader as retained
import test_native_c_log_collection as logs
from test_native_b_installation import world
from guard_sglang.native_c.log_collection import prepare_log_collection
from guard_sglang.native_c.log_file_execution import PROFILE
from guard_sglang.native_c.log_installation import SCHEMA, ROOT_ID, prepare_log_source_probe
from guard_sglang.native_c.sglang_serving_sources import source_profile
from guard_sglang.native_c.log_installed_execution import (installed_file_log_executor,
    review_installed_file_log_report, CAPTURE, STDOUT)


def source_capture(env, target, prepared, state):
    _, _, template, envelope = world(env.engine.version)
    config, _ = prepare_log_source_probe(prepared, env=env, target=target,
        site_packages_root='/EXAMPLE/site-packages', reader_context=template['actor_before'],
        mount_namespace=123, input_kind='EXAMPLE')
    packet = deepcopy(template)
    for k in ('version', 'environment_sha256', 'target_sha256', 'binding_sha256', 'attempt_sha256', 'input_kind'):
        packet[k] = config[k]
    packet.update(distributions=[], pth_files=[], metadata_approval_match=False)
    packet['roots'][0].update(id=ROOT_ID, metadata=False)
    row = deepcopy(packet['source_files'][0]); packet['source_files'] = []
    catalog = source_profile(env.engine.version)
    for index, path in enumerate(catalog['groups']['request_logging']):
        pin = catalog['sources'][path]
        item = {**deepcopy(row), 'root': ROOT_ID, 'relative_sha256': sha256_hex(path.encode()),
            'sha256': pin['sha256'], 'bytes': pin['size'], 'approved_digest_matches': True}
        item['identity'][1] += index; item['identity'][5] = pin['size']
        packet['source_files'].append(item)
    if state == 'missing_source':
        packet['source_files'].pop(); packet['inventory_complete'] = False
    if state == 'wrong_source':
        packet['source_files'][0]['sha256'] = '0' * 64
        packet['source_files'][0]['approved_digest_matches'] = False
    envelope.update(stdin_sha256=sha256_hex(canonical_json(config)), binding_before_sha256=config['binding_sha256'],
        binding_after_sha256=config['binding_sha256'], packet=packet)
    capture = {'schema': SCHEMA, 'preparation_sha256': sha256_hex(canonical_json(prepared)),
        'config': config, 'installation_envelope': envelope, 'raw_stdout': canonical_json(packet),
        'launch_argv_sha256': '8' * 64}
    if state == 'wrong_attempt': capture['preparation_sha256'] = '0' * 64
    if state == 'wrong_stdout': capture['raw_stdout'] = b'{}'
    return capture


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'missing_log', 'wrong_attempt', 'wrong_stdout',
    'missing_source', 'wrong_source', 'missing_companion', 'companion_limit'])
def test_source_selection_is_preflighted_before_reads_and_replayed_with_same_Guard_graph(tmp_path, version, state, monkeypatch):
    # Production pack; no seed pack, schema, rule or policy is changed.
    pack = load_pack(ROOT / 'packs/PACK-BASELINE')
    monkeypatch.setattr(retained, 'baseline_pack', lambda: pack)
    monkeypatch.setattr(logs, 'baseline_pack', lambda: pack)
    if state == 'companion_limit':
        from guard_sglang.native_c import log_installed_execution
        monkeypatch.setattr(log_installed_execution, 'LIMIT', 1)
    calls = []
    def selected(**kwargs):
        inputs = {'schema': 'guard-sglang-existing-log-file-inputs/1', 'sources': kwargs['sources'],
            'trial': kwargs['trial'], 'originals': kwargs['originals']}
        config = {'profile': PROFILE, 'attempt_id': kwargs['attempt_id']}
        for name, doc in {'policy': kwargs['policy'].to_dict(), 'plan': kwargs['plan'].to_dict(),
                'target': kwargs['target'], 'inputs': inputs}.items():
            raw = canonical_json(doc); path = tmp_path / ('input-' + name + '.json'); path.write_bytes(raw)
            config[name] = str(path); config[name + '_sha256'] = sha256_hex(raw)
        prepared = prepare_log_collection(**{k: kwargs[k] for k in ('check', 'env', 'policy', 'plan',
            'attempt_id', 'sources', 'trial', 'target')})
        capture = source_capture(kwargs['env'], kwargs['target'], prepared, state)
        runner = kwargs['runner']
        def counted(*args, **keys):
            calls.append(args[0]); return runner(*args, **keys)
        executor = installed_file_log_executor(config, source_capture=capture, runner=counted)
        executor.prepare(kwargs['check'], kwargs['env'], kwargs['policy'].values['OBS-03'])
        assert not calls
        draft = executor.run(kwargs['check'], kwargs['env'], kwargs['policy'].values['OBS-03'], None, kwargs['workdir'])
        if state == 'missing_companion': draft.artifacts = [a for a in draft.artifacts if a.name != CAPTURE]
        return draft
    monkeypatch.setattr(retained, 'collect_existing_file_log_originals', selected)
    if state in {'wrong_attempt', 'wrong_stdout', 'missing_source', 'wrong_source', 'companion_limit'}:
        with pytest.raises(ValueError): retained.graph(tmp_path, version, kubernetes=True)
        assert not calls
        return
    store, evd, result, report, args, *_ = retained.graph(tmp_path, version,
        'missing' if state == 'missing_log' else 'complete', kubernetes=True)
    if state == 'missing_companion':
        with pytest.raises(ValueError, match='ORIGINAL_NOT_UNIQUE'):
            review_installed_file_log_report(store, report.ref(), evd.ref())
        return
    review = review_installed_file_log_report(store, report.ref(), evd.ref())
    assert review['installation_review']['selected_logging_file_metadata_match']
    assert review['same_attempt_target_source_metadata_and_log_receipts_correlated']
    assert review['same_attempt_copy_bytes_correlated'] is (state != 'missing_log')
    assert review['original_security_verdict'] == result.verdicts.security.value
    if state == 'missing_log': assert result.verdicts.security.value != 'PASS'
    assert not review['actual_loaded_log_emitters_verified'] and not review['source_reader_is_log_emitter_verified']
    assert not review['actual_source_authority_verified'] and not review['independent_clock_verified'] and not review['whole_check_verified']
    assert all('exec' not in argv and 'attach' not in argv for argv in calls)
    for artifact in evd.artifacts:
        raw = (store.root / artifact.path).read_bytes()
        assert all(s.encode() not in raw for s in [*args['trial']['markers'].values(),
            *args['trial']['correlation'].values(), 'EXAMPLE-owned-private-dump'])
    stdout = next(a for a in evd.artifacts if a.name == STDOUT)
    assert json.loads((store.root / stdout.path).read_bytes())['schema'] == 'guard-sglang-installation-observation/1'
