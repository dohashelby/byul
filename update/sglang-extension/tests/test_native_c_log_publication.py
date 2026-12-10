"""Existing OBS-03 outputs survive rejected reuse, before any source read."""
from pathlib import Path
import pytest
import test_native_c_log_collection as generic
import test_native_c_log_kubernetes_reader as kubernetes
import test_native_c_log_file_reader as retained
from guard_sglang.native_c import log_collection, log_kubernetes_reader, log_file_reader


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('mode,name', [('generic', 'log_samples.json'), ('generic', log_collection.ARTIFACT),
    ('kubernetes', log_kubernetes_reader.ARTIFACT), ('kubernetes', log_kubernetes_reader.BINDING_ARTIFACT),
    ('retained', log_file_reader.ARTIFACT)])
def test_previous_original_is_preserved_and_no_source_read_occurs(tmp_path, version, mode, name, monkeypatch):
    calls = []; original_file = []
    module, function = {'generic': (generic, 'collect_log_originals'),
        'kubernetes': (kubernetes, 'collect_kubernetes_log_originals'),
        'retained': (retained, 'collect_existing_file_log_originals')}[mode]
    original = getattr(module, function)
    def guarded(**kwargs):
        root = Path(kwargs['workdir']); root.mkdir(parents=True, exist_ok=True)
        p = root / name; p.write_bytes(b'EXAMPLE-prior-original-must-survive\n'); original_file.append(p)
        if 'runner' in kwargs and kwargs['runner'] is not None:
            runner = kwargs['runner']
            def counted(*args, **keys): calls.append('api'); return runner(*args, **keys)
            kwargs['runner'] = counted
        if 'readers' in kwargs:
            readers = kwargs['readers']
            def counted_reader(*args, **keys): calls.append('source'); return next(iter(readers.values()))(*args, **keys)
            kwargs['readers'] = {key: counted_reader for key in readers}
        return original(**kwargs)
    monkeypatch.setattr(module, function, guarded)
    with pytest.raises(ValueError, match='OUTPUT_NOT_FRESH'):
        if mode == 'generic': generic.original_graph(tmp_path, version)
        elif mode == 'kubernetes': kubernetes.graph(tmp_path, version, 'complete')
        else: retained.graph(tmp_path, version, kubernetes=True)
    assert not calls
    assert original_file[0].read_bytes() == b'EXAMPLE-prior-original-must-survive\n'
    assert {p.name for p in original_file[0].parent.iterdir()} == {name}


def test_exclusive_publication_rejects_late_existing_file_and_preserves_bytes(tmp_path):
    outputs = log_collection.prepare_log_outputs(tmp_path, ['existing.json'])
    path = outputs['existing.json']; path.write_bytes(b'EXAMPLE-other-publisher')
    with pytest.raises(ValueError, match='OUTPUT_NOT_FRESH'):
        log_collection.publish_log_original(path, b'EXAMPLE-new')
    assert path.read_bytes() == b'EXAMPLE-other-publisher'


def test_publication_closure_includes_implementation_and_shared_SGLang_writers():
    from guard_sglang.native_c.log_file_execution import recipe_files
    paths = recipe_files()
    assert {Path(m.__file__) for m in (log_collection, log_kubernetes_reader, log_file_reader)} <= paths
