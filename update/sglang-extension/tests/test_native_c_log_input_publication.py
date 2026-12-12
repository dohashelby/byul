"""Validate source binding before publishing OBS03 selected input originals."""
from copy import deepcopy
from pathlib import Path
import stat
import pytest
from guard.models import Policy,load_pack
from tests.builders import ROOT
import test_native_c_log_installed_execution as existing
from guard_sglang.native_c.log_installed_factory import prepare_selected_log_inputs,selected_installed_log_factory


class _RejectedAfterValidation(RuntimeError):pass


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','wrong_attempt','wrong_stdout','missing_source'])
def test_selected_inputs_are_all_valid_before_any_publication(tmp_path,version,state,monkeypatch):
    environments=[];calls=[];original_capture=existing.source_capture
    def capture(env,*args):
        environments.append(env);return original_capture(env,*args)
    monkeypatch.setattr(existing,'source_capture',capture)
    root=tmp_path/'selected-inputs'
    def selected(config,*,source_capture,runner):
        candidate=deepcopy(source_capture)
        if state=='wrong_attempt':candidate['preparation_sha256']='0'*64
        if state=='wrong_stdout':candidate['raw_stdout']=b'{}'
        if state=='missing_source':
            import json
            packet=json.loads(candidate['raw_stdout']);packet['source_files'].pop()
            from guard.models import canonical_json
            candidate['raw_stdout']=canonical_json(packet)
        pol=Policy.model_validate_json(Path(config['policy']).read_bytes())
        def counted(*args,**kwargs):calls.append(args[0]);return runner(*args,**kwargs)
        args=dict(source_capture=candidate,check=load_pack(ROOT/'packs/PACK-BASELINE').checks['OBS-03'],
            env=environments[-1],values=pol.values['OBS-03'],workdir=root,runner=counted)
        if state!='normal':
            with pytest.raises(ValueError):prepare_selected_log_inputs(config,**args)
            assert not root.exists() and not calls
            raise _RejectedAfterValidation
        value=prepare_selected_log_inputs(config,**args)
        selection=value['selection']
        assert len(list(root.iterdir()))==3 and not calls
        assert Path(selection['source_stdout']['path']).read_bytes()==candidate['raw_stdout']
        import os
        if os.name=='posix':assert all(stat.S_IMODE(p.stat().st_mode)==0o600 for p in root.iterdir())
        assert not value['probe_invoked'] and not value['log_source_read_invoked']
        return selected_installed_log_factory(selection,runner=counted)
    monkeypatch.setattr(existing,'installed_file_log_executor',selected)
    if state!='normal':
        with pytest.raises(_RejectedAfterValidation):
            existing.test_source_selection_is_preflighted_before_reads_and_replayed_with_same_Guard_graph(tmp_path,version,'complete',monkeypatch)
        assert not calls
    else:
        existing.test_source_selection_is_preflighted_before_reads_and_replayed_with_same_Guard_graph(tmp_path,version,'complete',monkeypatch)
        assert calls
