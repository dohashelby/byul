"""Actual POSIX Writer files and the unchanged strict response parser.

No constructed START row, engine module or transport is used. The private temp
sink replaces the deployment mount only; production filesystem/source gates run.
"""
import json
import os
from pathlib import Path
import stat
import sys
import types

import pytest

from guard.adapters import sglang_response_sensor as sensor
from guard.adapters.sglang_response_preparation import candidate_session,release
from guard.adapters.sglang_response_recording import parse_recording


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_start_file_is_accepted_by_unmodified_strict_reader(tmp_path,version):
    assert sys.platform=='linux' and sys.version_info[:2]==(3,12), 'Run in the supported Linux3.12 direct-test environment'
    base=types.ModuleType('_guard_reuse_c_response_writer')
    source=Path(sensor.__file__).with_name('vllm_lifecycle_sensor.py')
    base.__file__=str(source)
    exec(compile(source.read_bytes(),str(source),'exec',dont_inherit=True,optimize=0),vars(base))
    assets,private,prepared=candidate_session(version)
    original_writer=base.Writer
    sensor.configure(base,release(version),private[sensor.KEY_FILE])
    sink=tmp_path/'private-sink';sink.mkdir(mode=0o700)
    assert stat.S_IMODE(sink.stat().st_mode)==0o700
    config=json.loads(assets['responses-settings.json'])
    config.update(output_dir=str(sink),control_path=str(sink/'SEALED'))
    config_sha=prepared['assets']['responses-settings.json']['sha256']
    observer=base.Observer(config,config_sha)
    module={'module':sensor.SERVING,'verified':False}
    try:
        # The real Observer lazily constructs Writer, whose __init__ calls
        # self.write(START) directly, bypassing Observer.emit(START).
        observer.emit('MODULE',module)
        assert observer.writer is not None
        observer.writer.close('SEALED')
    finally:
        observer.close()
    file,=sink.glob('pid-*.jsonl')
    assert file.stat().st_uid==os.geteuid() and stat.S_IMODE(file.stat().st_mode)==0o600
    raw=file.read_bytes()
    rows,summary=parse_recording(raw,prepared)
    assert base.Writer is not original_writer
    assert [r['event'] for r in rows]==['START','MODULE','END']
    assert rows[0]['payload']['response_key_sha256']==prepared['private_files'][sensor.KEY_FILE]['sha256']
    assert rows[0]['payload']['sensor_sha256']==prepared['assets']['guard_stored_response_sensor.py']['sha256']
    assert rows[1]['payload']==module and 'response_key_sha256' not in module
    assert summary['recording_closed'] and summary['recording_end']=='SEALED'
    assert all(summary[k] is False for k in ('producer_authenticated','runtime_qualified',
        'object_owner_verified','worker_effect_verified','output_delivery_verified','whole_scope_complete'))
    assert 'response_call_pair_unavailable' in summary['gaps']
    assert prepared['runtime_qualified'] is False and prepared['native_producer_registered'] is False
    assert private[sensor.KEY_FILE].decode() not in raw.decode()
    assert json.loads(private[sensor.KEY_FILE])['key_hex'].encode() not in raw
