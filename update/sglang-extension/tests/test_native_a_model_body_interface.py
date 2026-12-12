"""Exact existing B -> private A interface; no engine/body/weights are called."""
from pathlib import Path
import sys
import types
import pytest
from guard.models import sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a import sglang_reuse_a_model_selection_sensor as sensor
from guard_sglang.native_a import sglang_reuse_a_identity_sensor as helper
from guard_sglang.native_b import sensor as b


def test_actual_preserved_B_interface_accepts_private_A_asset_without_a_shared_alias(tmp_path):
    raw=Path(sensor.__file__).read_bytes()
    path=tmp_path/'owned_a/sglang_reuse_a_model_selection_sensor.py'
    path.parent.mkdir();path.write_bytes(raw)
    peer=types.ModuleType('_owned_A_private_body_fixture');peer.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(peer))
    peer.ROOT=tmp_path
    before=sys.getprofile();monitor=getattr(sys,'monitoring',None)
    tool=monitor.get_tool(4) if monitor is not None else None
    exported=b.sglang_reuse_b_load_probe(peer,sha256_hex(raw),helper,code_digest)
    assert exported['probe'] is peer.sglang_reuse_a_model_load_body_probe
    assert exported['runtime_support'] is peer.sglang_reuse_a_load_body_runtime_support
    support=exported['runtime_support']()
    assert support['tool_reserved'] is support['callbacks_installed'] is False
    assert support['installed_engine_source_verified'] is support['device_execution_verified'] is False
    assert sys.getprofile() is before
    if monitor is not None:assert monitor.get_tool(4)==tool
    assert not (tmp_path/'guard_model_selection_sensor.py').exists()


def test_missing_or_wrong_private_body_asset_is_not_an_interface(tmp_path):
    assert sensor.sglang_reuse_a_load_body_interface(None,None,None,None) is None
    wrong=types.ModuleType('_owned_wrong_body');wrong.__file__=str(tmp_path/'guard_model_selection_sensor.py')
    with pytest.raises(ValueError,match='SGLANG_MODEL_LOAD_INTERFACE_ASSET_UNVERIFIED'):
        sensor.sglang_reuse_a_load_body_interface(wrong,'0'*64,helper,code_digest)
