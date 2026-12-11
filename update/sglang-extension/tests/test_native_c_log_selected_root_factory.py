"""Standard selected factory section -> existing original OBS03 Guard graph."""
from copy import deepcopy
import pytest
import test_native_c_log_installed_factory as existing
from guard_sglang.native_c.log_installed_factory import selected_log_analysis_factory


@pytest.mark.parametrize('config',[{}, {'log_analysis':None},
    {'log_analysis':{'profile':'unselected'}},
    {'log_analysis':{},'lab_activation':True}])
def test_missing_or_unselected_section_never_constructs_a_reader(config):
    before=deepcopy(config)
    with pytest.raises(ValueError):selected_log_analysis_factory(config)
    assert config==before


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['complete','metadata_changed'])
def test_root_factory_reuses_selected_original_input_source_and_Guard_graph(tmp_path,version,state,monkeypatch):
    def selected(config,*,runner=None):
        # No fake environment override is introduced by the wrapper. The
        # existing fixture runner is injected solely at the EXAMPLE boundary.
        root={'log_analysis':config,'unrelated':'EXAMPLE-not-source-or-credentials'}
        before=deepcopy(root);executor=selected_log_analysis_factory(root)
        assert root==before
        executor.runner=runner
        return executor
    monkeypatch.setattr(existing,'selected_installed_log_factory',selected)
    existing.test_exact_source_original_selection_reuses_existing_OBS03_Guard_graph(tmp_path,version,state,monkeypatch)
