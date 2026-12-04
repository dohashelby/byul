"""Resolve fixed SGLang assets and the existing upstream lifecycle helper."""
from pathlib import Path
from guard.adapters import vllm_lifecycle_sensor


def asset_bytes(name):
    if type(name) is not str or Path(name).is_absolute() or '..' in Path(name).parts:
        raise ValueError('SGLANG_ASSET_NAME_INVALID')
    path=(Path(vllm_lifecycle_sensor.__file__) if name=='vllm_lifecycle_sensor.py'
        else Path(__file__).parent/name)
    return path.read_bytes()
