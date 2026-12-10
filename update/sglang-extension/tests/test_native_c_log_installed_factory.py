"""Pinned input files -> existing both-release collector/judge/report tests."""
from pathlib import Path
import pytest
from guard.models import Policy, sha256_hex, load_pack
from tests.builders import ROOT
import test_native_c_log_installed_execution as existing
from guard_sglang.native_c.log_installed_factory import prepare_selected_log_inputs, selected_installed_log_factory


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'missing_stdout', 'metadata_changed', 'between_prepare_and_run'])
def test_exact_source_original_selection_reuses_existing_OBS03_Guard_graph(tmp_path, version, state, monkeypatch):
    counted_runner = []
    environments = []
    original_capture = existing.source_capture
    def capture_environment(env, *args):
        environments.append(env)
        return original_capture(env, *args)
    monkeypatch.setattr(existing, 'source_capture', capture_environment)
    def selected(config, *, source_capture, runner):
        root = tmp_path / 'selected-inputs'; root.mkdir()
        def counted(*args, **kwargs):
            counted_runner.append(args[0]); return runner(*args, **kwargs)
        pol = Policy.model_validate_json(Path(config['policy']).read_bytes())
        args = dict(source_capture=source_capture, check=load_pack(ROOT / 'packs/PACK-BASELINE').checks['OBS-03'],
            env=environments[-1], values=pol.values['OBS-03'], workdir=root, runner=counted)
        prepared = prepare_selected_log_inputs(config, **args)
        selection = prepared['selection']
        stdout = Path(selection['source_stdout']['path']); capture = Path(selection['source_capture']['path'])
        assert not counted_runner and stdout.read_bytes() == source_capture['raw_stdout']
        assert sha256_hex(stdout.read_bytes()) == selection['source_stdout']['sha256']
        assert not prepared['probe_invoked'] and not prepared['log_source_read_invoked'] and not prepared['whole_check_verified']
        with pytest.raises(ValueError): prepare_selected_log_inputs(config, **args)
        if state == 'missing_stdout': stdout.unlink()
        if state == 'metadata_changed': capture.write_bytes(b'{}')
        executor = selected_installed_log_factory(selection, runner=counted)
        if state == 'between_prepare_and_run':
            class Delayed:
                def prepare(self, *args):
                    result = executor.prepare(*args)
                    stdout.write_bytes(b'{}')
                    return result
                def run(self, *args): return executor.run(*args)
            return Delayed()
        return executor
    monkeypatch.setattr(existing, 'installed_file_log_executor', selected)
    if state != 'complete':
        with pytest.raises(ValueError, match='ORIGINAL_UNAVAILABLE_OR_CHANGED'):
            existing.test_source_selection_is_preflighted_before_reads_and_replayed_with_same_Guard_graph(
                tmp_path, version, 'complete', monkeypatch)
        assert counted_runner == []
    else:
        existing.test_source_selection_is_preflighted_before_reads_and_replayed_with_same_Guard_graph(
            tmp_path, version, 'complete', monkeypatch)
        assert counted_runner and all('exec' not in args and 'attach' not in args for args in counted_runner)
