from importlib.util import module_from_spec, spec_from_file_location
from copy import deepcopy
from pathlib import Path
from unittest import TestCase


spec = spec_from_file_location("model_asset_gate",
                               Path(__file__).resolve().parents[1] / "deploy/install/model_asset_gate.py")
gate = module_from_spec(spec)
spec.loader.exec_module(gate)
IMAGE = "local/byul-runtime@sha256:" + "a" * 64


class ModelAssetGateTests(TestCase):
    def test_gate_uses_the_engine_read_only_mount_before_engine_start(self):
        for engine in ("vllm", "sglang"):
            with self.subTest(engine=engine):
                mount = {"name": "model", "mountPath": "/models", "readOnly": True}
                pod = {
                    "containers": [{"name": "engine", "image": engine, "volumeMounts": [mount],
                                    "securityContext": {"runAsUser": 2000}}],
                    "initContainers": [{"name": "existing"}],
                    "volumes": [{"name": "model", "hostPath": {"path": "/srv/model", "type": "Directory"}}],
                }
                original = {"kind": "Deployment", "apiVersion": "apps/v1",
                            "spec": {"template": {"spec": pod}}}
                changed = gate.render(original, image=IMAGE, config_map="model-approved", manifest_sha256="b" * 64)
                actual = changed["spec"]["template"]["spec"]
                previous, init = actual["initContainers"]
                self.assertEqual(previous, {"name": "existing"})
                self.assertEqual(actual["containers"], pod["containers"])
                self.assertEqual(init["volumeMounts"][0], mount)
                self.assertEqual(init["securityContext"]["runAsUser"], 2000)
                self.assertEqual(init["args"][-4:], ["--manifest-sha256", "b" * 64, "--root", "/models"])
                self.assertEqual(len(pod["initContainers"]), 1)
                with self.assertRaisesRegex(ValueError, "already uses"):
                    gate.render(changed, image=IMAGE, config_map="model-approved", manifest_sha256="b" * 64)
                shadow = deepcopy(original)
                shadow_pod = shadow["spec"]["template"]["spec"]
                shadow_pod["containers"][0]["volumeMounts"].append(
                    {"name": "adapter", "mountPath": "/models/adapter", "readOnly": True}
                )
                with self.assertRaisesRegex(ValueError, "overlaps"):
                    gate.render(shadow, image=IMAGE, config_map="model-approved", manifest_sha256="b" * 64)
                writer = deepcopy(original)
                writer_pod = writer["spec"]["template"]["spec"]
                writer_pod["initContainers"].append({
                    "name": "writer", "restartPolicy": "Always",
                    "volumeMounts": [{"name": "model", "mountPath": "/data"}],
                })
                with self.assertRaisesRegex(ValueError, "writable mount"):
                    gate.render(writer, image=IMAGE, config_map="model-approved", manifest_sha256="b" * 64)
                mount["readOnly"] = False
                with self.assertRaisesRegex(ValueError, "read-only"):
                    gate.render(original, image=IMAGE, config_map="model-approved", manifest_sha256="b" * 64)
