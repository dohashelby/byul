"""Normal Python descriptor compatibility, not physical/model revision proof."""
from functools import wraps
from types import ModuleType
import sys

import pytest

from guard.adapters.sglang_input_path_sensor import _model_forward_descriptor
from guard.adapters.sglang_input_path_recording import _selected_code
from guard.adapters.sglang_input_field_control import _selected_python_forward_bindings
from tests.test_sglang_reuse_a_selected_provenance import sample


@pytest.mark.parametrize('depth', [0, 1, 2])
def test_normal_wrapped_forward_resolves_exact_inner_function_without_replacing_the_call(monkeypatch, depth):
    module = ModuleType('sglang.srt.models.example_decorated')
    source = b'class Model:\n def forward(self,input_ids,forward_batch=None): return input_ids\n'
    filename = '/EXAMPLE/sglang/srt/models/example_decorated.py'
    exec(compile(source, filename, 'exec', dont_inherit=True, optimize=0), vars(module))
    monkeypatch.setitem(sys.modules, module.__name__, module)
    original = module.Model.forward
    calls = []
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            calls.append(function)
            return function(*args, **kwargs)
        return wrapped
    descriptor = original
    for _ in range(depth): descriptor = decorate(descriptor)
    module.Model.forward = descriptor
    model = module.Model()
    name, cls, resolved, observed_depth = _model_forward_descriptor(model)
    assert name == module.__name__ and cls == 'Model' and resolved is original and observed_depth == depth
    assert resolved.__code__.co_filename == filename and not calls
    opaque = object()
    assert model.forward(opaque) is opaque and len(calls) == depth
    assert module.Model.forward is descriptor


def test_optional_wrapper_metadata_preserves_old_rows_and_partial_provenance():
    row = sample()
    code = row['state']['selected_model_code']
    code.update(actual_gpu_execution_verified=False, approved_revision_binding_verified=False)
    assert _selected_code(code) is True
    code.update(forward_wrapper_depth=1, outer_wrapper_execution_verified=False)
    assert _selected_code(code) is True
    result = _selected_python_forward_bindings(row)
    candidate, = result['candidates']
    assert candidate['forward_wrapper_depth'] == 1 and candidate['outer_wrapper_execution_verified'] is False
    assert candidate['approved_revision_binding_verified'] is candidate['device_execution_verified'] is False
