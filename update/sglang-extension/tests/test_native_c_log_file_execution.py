"""Installed explicit executor -> existing typed Guard graph, both releases."""
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json, sha256_hex
import test_native_c_log_file_reader as retained
from guard_sglang.native_c.log_file_execution import PROFILE, existing_file_log_executor
from guard_sglang.native_c.log_file_reader import review_existing_file_log_report


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'missing', 'wrong_digest', 'inputs_changed', 'wrong_policy', 'unsupported_reader'])
def test_explicit_existing_source_executor_is_preflighted_and_bound_to_original_Guard_graph(tmp_path, version, state, monkeypatch):
    api_calls = []
    def selected(**kwargs):
        root = Path(kwargs['workdir']).parent
        inputs = {'schema': 'guard-sglang-existing-log-file-inputs/1', 'sources': kwargs['sources'],
            'trial': kwargs['trial'], 'originals': kwargs['originals']}
        if state == 'unsupported_reader':
            inputs = deepcopy(inputs); inputs['sources'][1]['kind'] = 'system_journal'
        docs = {'policy': kwargs['policy'].to_dict(), 'plan': kwargs['plan'].to_dict(),
            'target': kwargs['target'], 'inputs': inputs}
        config = {'profile': PROFILE, 'attempt_id': kwargs['attempt_id']}
        for name, doc in docs.items():
            raw = canonical_json(doc); path = root / ('executor-' + name + '.json'); path.write_bytes(raw)
            config[name] = str(path); config[name + '_sha256'] = sha256_hex(raw)
        if state == 'inputs_changed': Path(config['inputs']).write_bytes(b'{}')
        runner = kwargs['runner']
        def counted(*args, **keys):
            api_calls.append(args[0]); return runner(*args, **keys)
        executor = existing_file_log_executor(config, runner=counted)
        values = kwargs['policy'].values['OBS-03']
        if state == 'wrong_policy': values = {**values, 'allowed_log_fields': []}
        before = len(api_calls)
        args, originals, prepared = executor.prepare(kwargs['check'], kwargs['env'], values)
        assert len(api_calls) == before == 0
        assert prepared['requests_sent'] is False and originals == kwargs['originals']
        assert prepared['target_sha256'] == sha256_hex(canonical_json(args['target']))
        return executor.run(kwargs['check'], kwargs['env'], values, None, kwargs['workdir'])
    monkeypatch.setattr(retained, 'collect_existing_file_log_originals', selected)
    if state in {'inputs_changed', 'wrong_policy', 'unsupported_reader'}:
        with pytest.raises(ValueError): retained.graph(tmp_path, version, kubernetes=True)
        assert not api_calls
    else:
        store, evd, result, report, *_ = retained.graph(tmp_path, version, state, kubernetes=True)
        review = review_existing_file_log_report(store, report.ref(), evd.ref())
        assert review['same_attempt_generation_and_source_bytes_correlated']
        assert review['same_attempt_copy_bytes_correlated'] is (state == 'complete')
        assert review['original_security_verdict'] == result.verdicts.security.value
        if state != 'complete': assert result.verdicts.security.value != 'PASS'
        assert review['whole_check_verified'] is False
        assert any('logs' in argv for argv in api_calls)
        assert all('exec' not in argv and 'attach' not in argv for argv in api_calls)
