"""Real private bootstrap/Writer/parser, no engine/SDK import or network."""
import hashlib
import os
from pathlib import Path
import runpy
import time
import types
import uuid
import pytest
from guard_sglang.native_c.usage_settings import prepare_usage_settings,parse_settings_recording
from guard_sglang.native_c import usage_settings_sensor as sensor


class PropertyTrap:
    @property
    def __dict__(self):raise AssertionError('EXAMPLE-observer-called-property')
    @property
    def export_metrics_to_file(self):raise AssertionError('EXAMPLE-observer-called-property')


def test_untrusted_properties_are_not_read_as_effective_settings():
    assert sensor.settings(PropertyTrap())=={'export_metrics_to_file':None,'directory_configured':False,'snapshot_complete':False}
    assert sensor.settings(types.SimpleNamespace(export_metrics_to_file=False,export_metrics_to_file_dir=None))['snapshot_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_pre_engine_bootstrap_real_closed_Writer_and_pair_reader_preserve_returns_and_exceptions(version):
    session=uuid.uuid4().hex;assets,prepared=prepare_usage_settings(version,session)
    root=Path('/guard-lifecycle');root.mkdir(mode=0o700,exist_ok=True)
    directory=Path(prepared['data_directory']);directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():(root/name).write_bytes(raw)
    namespace=runpy.run_path(str(root/'usage-settings-bootstrap.py'));base=namespace['base'];observer=base._OBSERVER
    obj=types.SimpleNamespace(export_metrics_to_file=False,export_metrics_to_file_dir=None)
    def original(args):return []
    wrapped=observer.wrap(sensor.MODULE,'request_metrics_exporter.create_request_metrics_exporters',original)
    assert wrapped(obj)==[]
    class Expected(Exception):pass
    def failing(args):raise Expected('EXAMPLE-do-not-record-exception')
    with pytest.raises(Expected):observer.wrap(sensor.MODULE,'request_metrics_exporter.create_request_metrics_exporters',failing)(obj)
    base.seal(prepared['settings_path'])
    deadline=time.monotonic()+2
    while not observer.writer.closed and time.monotonic()<deadline:time.sleep(.01)
    assert observer.writer.closed
    raw=next(directory.glob('pid-*.jsonl')).read_bytes();report=parse_settings_recording(raw,prepared)
    assert len(report['calls'])==2 and report['accounting']=={'calls':2,'returns':1,'raises':1,'metadata_failures':0}
    assert report['recording_end']=='SEALED'
    assert not report['producer_authenticated'] and not report['fresh_process_verified']
    assert not report['initial_or_periodic_JSON_report_verified'] and not report['all_reporting_paths_observed']
    assert b'EXAMPLE-do-not-record-exception' not in raw
    assert all(not c['source_pair_verified'] for c in report['calls']) # EXAMPLE direct calls are not loader-qualified.
    with pytest.raises(ValueError):parse_settings_recording(raw+b'\n',prepared)
