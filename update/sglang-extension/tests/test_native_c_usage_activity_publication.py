"""Output boundary only: no source observer, activation or engine is invoked."""
from pathlib import Path
import os
import stat
import pytest

from guard.models import canonical_json, sha256_hex, load_pack
from tests.builders import ROOT, policy
from guard.core.select import select
from test_native_c_permission_effects import example
from guard_sglang.native_c.usage_activity_execution import SavedFileActivityExecutor


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['fresh', 'retained_review', 'retained_originals', 'symlink_review'])
def test_selected_Linux_publication_is_private_exclusive_and_preflighted_before_source_reads(tmp_path, version, state, monkeypatch):
    assert os.name == 'posix', 'SELECTED_LINUX_FILE_EFFECT_REQUIRED'
    env, *_ = example(version)
    pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['OBS-04']
    values = {'usage_allowed': False, 'usage_report_paths': [], 'usage_settings_fresh_process': True}
    pol = policy(pack.ref(), scope={'include': ['OBS-04']}, values={'OBS-04': values})
    plan = select(pack, [env], pol)
    # These are bounded EXAMPLE output fixtures. Stub only the unrelated input
    # decoder, so no fake activation is fed to the original judge or report.
    cfg = {}
    for key in ('prepared', 'packet'):
        body = canonical_json({'schema': 'EXAMPLE-publication-only', 'slot': key})
        path = tmp_path / (key + '.json'); path.write_bytes(body)
        cfg[key] = str(path); cfg[key + '_sha256'] = sha256_hex(body)
    executor = SavedFileActivityExecutor(cfg); calls = []
    def decoded(*args):
        calls.append(True)
        return {'whole_check_verified': False, 'all_reporting_paths_observed': False}, pol, plan
    monkeypatch.setattr(executor, 'prepare', decoded)
    workdir = tmp_path / 'capture'; workdir.mkdir()
    review = workdir / 'file-export-activation-review.json'; retained = b'EXAMPLE-owned-retained-original'
    target = tmp_path / 'private-retained.json'
    if state == 'retained_review': review.write_bytes(retained)
    if state == 'retained_originals':
        (workdir / 'source-originals').mkdir(); (workdir / 'source-originals/previous.json').write_bytes(retained)
    if state == 'symlink_review': target.write_bytes(retained); review.symlink_to(target)
    if state != 'fresh':
        with pytest.raises(ValueError): executor.run(check, env, values, None, workdir)
        assert calls == []
        if state in {'retained_review', 'symlink_review'}: assert review.read_bytes() == retained
        else: assert (workdir / 'source-originals/previous.json').read_bytes() == retained
        if state == 'symlink_review': assert target.read_bytes() == retained and review.is_symlink()
        return
    draft = executor.run(check, env, values, None, workdir)
    assert calls == [True] and len(draft.artifacts) == 3
    originals = {a.name: a.path.read_bytes() for a in draft.artifacts}
    assert all(stat.S_IMODE(a.path.stat().st_mode) == 0o600 for a in draft.artifacts)
    assert not draft.normal_control.attempted and draft.normal_control.succeeded is None
    for key in ('usage_new_local_reports', 'usage_sink_receipts', 'usage_settings_fresh_process'):
        assert not draft.observations[key].collected and draft.observations[key].value is None
    with pytest.raises(ValueError): executor.run(check, env, values, None, workdir)
    assert calls == [True] and originals == {a.name: a.path.read_bytes() for a in draft.artifacts}
