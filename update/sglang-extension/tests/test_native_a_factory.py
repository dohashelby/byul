"""Narrow upstream-extension selection and import-isolation checks."""
import json
import subprocess
import sys

from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory,evidence_contract


def test_explicit_selector_has_no_common_or_vllm_fallback_replacement():
    for version in ('0.5.22','0.5.23'):
        assert callable(executor_factory('stream_buffer','sglang-owned-cohort-budget',version))
    assert executor_factory('stream_buffer','vllm','0.31.0') is None
    assert executor_factory('stream_buffer','sglang-owned-cohort-budget','0.5.24') is None
    assert executor_factory('request_termination','sglang-owned-cohort-budget','0.5.23') is None


def test_contribution_import_does_not_load_engine_or_observer():
    code="from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory; import sys,json; " \
        "executor_factory('stream_buffer','sglang-owned-cohort-budget','0.5.23'); " \
        "print(json.dumps([n for n in sys.modules if n in {'torch','sglang','vllm'} or n.startswith(('sglang.','torch.','vllm.')) or n.endswith('sglang_reuse_a_scheduler_sensor')]))"
    result=subprocess.run([sys.executable,'-c',code],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout)==[]


def test_unselected_evidence_contract_is_not_implicitly_enabled():
    import pytest
    with pytest.raises(ValueError,match='SGLANG_A_EVIDENCE_CONTRACT_UNSUPPORTED'):
        evidence_contract('automatic_retry')
