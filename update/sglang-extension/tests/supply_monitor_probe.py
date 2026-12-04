"""Own stdlib-only CPython monitoring check; never starts an engine."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor


def main():
    if sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 12):
        raise RuntimeError('EXAMPLE_CPYTHON_312_REQUIRED')
    from importlib.resources import files
    from importlib.machinery import SourceFileLoader
    path = Path(str(files('guard_sglang.native_b').joinpath('sensor.py')))
    spec = importlib.util.spec_from_file_location('_owned_supply_monitor_direct', path, loader=SourceFileLoader('_owned_supply_monitor_direct', str(path)))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    class Events:
        modules = (module.WEIGHTS,)
        def __init__(self): self.events = []; self.operation = 0
        def active(self): return True
        def serial(self): self.operation += 1; return self.operation
        def digest(self, domain, value): return hashlib.sha256(domain.encode() + value).hexdigest()
        def emit(self, event, payload): self.events.append((event, payload))
    def buffered_multi_thread_safetensors_weights_iterator():
        def _load_file(owner):
            with owner:
                return owner
        return _load_file
    original = buffered_multi_thread_safetensors_weights_iterator()
    # This is owned EXAMPLE source. Its code digest is not a vendor source pin.
    original.__code__ = original.__code__.replace(
        co_qualname=next(iter(module._READER_TASK_QUALNAMES)))
    events = Events(); monitor = sys.monitoring
    if monitor.get_tool(3) is not None or monitor.get_tool(4) is not None:
        raise RuntimeError('EXAMPLE_MONITOR_TOOL_OCCUPIED')
    prior = sys.getprofile()
    monitor.use_tool_id(4, '_owned_direct_other_tool')
    def other(*args): return None
    monitor.register_callback(4, monitor.events.PY_UNWIND, other)
    monitor.set_events(4, monitor.events.PY_UNWIND)
    probe = module.sglang_reuse_b_reader_native_probe(events, 'a'*64,
        lambda code: hashlib.sha256(code.co_code).hexdigest(), 900)
    try:
        probe.start((original.__code__,), io.BytesIO)
        with ThreadPoolExecutor(max_workers=1) as pool:
            results = list(pool.map(original, [io.BytesIO(b'EXAMPLE'), io.BytesIO(b'EXAMPLE')]))
        assert all(value.closed for value in results)
        probe.close()
        tasks = [p for event, p in events.events if event == 'SG_SUPPLY_READER_TASK' and p['phase'] == 'RETURN']
        native = [p for event, p in events.events if event == 'SG_SUPPLY_READER_NATIVE' and p['phase'] == 'RETURN']
        assert len(tasks) == len(native) == 2
        assert tasks[0]['thread_id'] == tasks[1]['thread_id']
        assert tasks[0]['task_operation'] != tasks[1]['task_operation']
        assert {p['loader_task_operation'] for p in native} == {p['task_operation'] for p in tasks}
        assert probe.summary()['loader_tasks']['coverage_complete']
        assert monitor.get_tool(3) is None and monitor.get_events(3) == 0
        assert monitor.get_local_events(3, original.__code__) == 0
        assert monitor.get_tool(4) == '_owned_direct_other_tool'
        assert monitor.get_events(4) == monitor.events.PY_UNWIND
        assert monitor.register_callback(4, monitor.events.PY_UNWIND, other) is other
        assert sys.getprofile() is prior
        print(json.dumps({'schema':'guard-owned-loader-activation-direct/1',
            'runtime':sys.version.split()[0], 'platform':sys.platform,
            'example_only':True, 'loader_returns':len(tasks), 'native_exit_returns':len(native),
            'same_thread_distinct_activations':True, 'tool3_released':True,
            'other_tool_callback_preserved':True, 'engine_started':False,
            'native_safetensors_verified':False, 'gpu_completion_verified':False}))
    finally:
        if monitor.get_tool(3) == probe.token: probe.close()
        monitor.set_events(4, 0)
        monitor.register_callback(4, monitor.events.PY_UNWIND, None)
        monitor.free_tool_id(4)


if __name__ == '__main__': main()
