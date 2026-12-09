from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

spec = spec_from_file_location("performance_byul_off", Path(__file__).resolve().parents[1] /
                             "deploy/install/performance_byul_off.py")
tool = module_from_spec(spec)
spec.loader.exec_module(tool)


def test_off_patch_removes_audit_and_preserves_engine_options_and_tetragon():
    source = {
        "metadata": {"resourceVersion": "42"},
        "spec": {"template": {"spec": {
            "initContainers": [{"name": "engine-assets"}, {"name": "install-byul-audit"}],
            "containers": [{"name": "engine", "image": "engine:retained", "args": ["--model", "fixture"],
                            "env": [{"name": "VLLM_PLUGINS", "value": "platform_adapter,byul_audit"},
                                    {"name": "PYTHONPATH", "value": "/opt/byul-audit-plugin:/opt/existing"},
                                    {"name": "BYUL_AUDIT_PLUGIN_SHA256", "value": "a"*64},
                                    {"name": "EXISTING", "value": "keep"}],
                            "volumeMounts": [{"name": "byul-audit-plugin"}, {"name": "models"}]}],
            "volumes": [{"name": "byul-audit-plugin"}, {"name": "models"}],
        }}},
    }
    patch = tool.build_patch(source, "engine")
    assert patch[0] == {"op": "test", "path": "/metadata/resourceVersion", "value": "42"}
    pod = patch[1]["value"]
    engine = pod["containers"][0]
    assert engine["env"] == [{"name": "VLLM_PLUGINS", "value": "platform_adapter"},
                             {"name": "PYTHONPATH", "value": "/opt/existing"},
                             {"name": "EXISTING", "value": "keep"}]
    assert engine["image"] == "engine:retained" and engine["args"] == ["--model", "fixture"]
    assert pod["initContainers"] == [{"name": "engine-assets"}]
    assert pod["volumes"] == [{"name": "models"}]
    assert engine["volumeMounts"] == [{"name": "models"}]
