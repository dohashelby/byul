"""Separate v2 selection coverage and byte-identical original v1 assets."""
import os
from pathlib import Path
import runpy,time,types,uuid
import pytest
from guard_sglang.native_c.usage_settings import prepare_usage_settings,parse_settings_recording
from guard_sglang.native_c.usage_selection import prepare_exporter_selection,parse_exporter_selection


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_v1_preparation_bytes_stay_identical_to_published_checkpoint(version):
    # The original function source is a reviewed fixture, not a module alias.
    fixture=Path(__file__).with_name('test_native_c_usage_settings_v1.py.txt')
    module=types.ModuleType('_EXAMPLE_frozen_usage_settings_v1');module.__file__=str(fixture)
    module.__package__='guard_sglang.native_c'
    exec(compile(fixture.read_bytes(),str(fixture),'exec',dont_inherit=True,optimize=0),vars(module))
    assets,receipt=module.prepare_usage_settings(version,'a'*32)
    current,now=prepare_usage_settings(version,'a'*32)
    assert current==assets and now==receipt


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_v2_observes_actual_manager_list_without_changing_constructor_return_or_v1(version):
    assets,prepared=prepare_exporter_selection(version,uuid.uuid4().hex)
    root=Path('/guard-lifecycle');root.mkdir(mode=0o700,exist_ok=True)
    directory=Path(prepared['data_directory']);directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():(root/name).write_bytes(raw)
    namespace=runpy.run_path(str(root/'usage-settings-bootstrap.py'));base=namespace['base'];observer=base._OBSERVER
    owner=types.SimpleNamespace();args=types.SimpleNamespace(export_metrics_to_file=False,export_metrics_to_file_dir=None)
    def original(self,server_args):self.server_args=server_args;self._exporters=[object()]
    wrapped=observer.wrap('sglang.srt.observability.request_metrics_exporter','RequestMetricsExporterManager.__init__',original)
    assert wrapped(owner,args) is None
    base.seal(prepared['settings_path']);end=time.monotonic()+2
    while not observer.writer.closed and time.monotonic()<end:time.sleep(.01)
    raw=next(directory.glob('pid-*.jsonl')).read_bytes();result=parse_exporter_selection(raw,prepared)
    assert result['schema']=='guard-sglang-usage-settings-review/2'
    assert result['manager_selections'][0]['selection']=={'count':1,'file_exporters':0,'other_exporters':1}
    assert not result['manager_selections'][0]['source_pair_verified'] # Unit callback is EXAMPLE, not an engine module.
    assert not result['actual_send_verified'] and not result['whole_check_verified']
    with pytest.raises(ValueError):parse_settings_recording(raw,prepared)


def test_v2_reads_safe_builtin_slots_even_with_nonempty_resolution_dict_without_properties():
    assets,_=prepare_exporter_selection('0.5.23','a'*32)
    module=types.ModuleType('_EXAMPLE_v2_settings');exec(compile(assets['guard_usage_settings_sensor.py'],'EXAMPLE-asset','exec'),vars(module))
    class SlotAndDict:
        __slots__=('export_metrics_to_file','export_metrics_to_file_dir','__dict__')
    args=SlotAndDict();args.export_metrics_to_file=False;args.export_metrics_to_file_dir=None
    args.resolution_bookkeeping='EXAMPLE-never-observe-bookkeeping'
    result=module.settings(args)
    assert result=={'export_metrics_to_file':False,'directory_configured':False,'snapshot_complete':True}
    assert 'bookkeeping' not in str(result)
    class Trap:
        @property
        def __dict__(self):raise AssertionError('property read')
        @property
        def export_metrics_to_file(self):raise AssertionError('property read')
    assert module.settings(Trap())['snapshot_complete'] is False
