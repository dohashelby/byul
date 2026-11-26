import json
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
import zipfile

from guard.executors.supply_boot_contract import CHECK_PROFILES, validate_record
from supply_cost_probe import copy_model
import supply_lab
import supply_producer as producer


class ProducerTests(unittest.TestCase):
    def test_actual_bundle_and_probe_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reference = root / "ref"
            reference.write_bytes(b"{}")
            archive, sources = supply_lab.bundle(root, reference)
            tools = root / "tools"
            tools.mkdir()
            for name, data in sources.items():
                (tools / name).write_bytes(data)
            with zipfile.ZipFile(archive) as bundle:
                self.assertIn("supply_native.py", bundle.namelist())
                self.assertEqual(bundle.read("__main__.py"), Path(producer.__file__).read_bytes())
            self.assertEqual(producer.verify_bundle(archive, tools), sha256(archive.read_bytes()).hexdigest())
            for cid, (name, profile) in producer.CASES.items():
                self.assertEqual(profile, CHECK_PROFILES[cid])
                req = {"check_id": cid, "role": "normal", "session": "b" * 32, "native_session": "b" * 32,
                       "native_manifest_sha256": "0" * 64}
                cmd = producer.probe_command(req, root / "case")
                raw = sources["supply_" + name + "_probe.py"].decode()
                for flag in [value for value in cmd if value.startswith("--")]:
                    self.assertIn('"' + flag + '"', raw, (cid, flag))
                self.assertEqual("--native-session" in cmd, cid == "SUP-16")
            (tools / "supply_reader_probe.py").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                producer.verify_bundle(archive, tools)

    def test_record_bytes_and_empty_result(self):
        request = {"check_id": "PLT-03", "role": "normal", "environment_ref": {"id": "test"},
                   "target_sha256": "3" * 64}
        result = {"rows": [{"object_sha256": "2" * 64, "identity_sha256": "1" * 64, "outcome": "allowed"}],
                  "change": {"kind": "file-open", "applied": False, "denied": False, "actor_sha256": "1" * 64,
                             "sensor_started_before_consumption": True}, "evidence": {"attempts": 1}}
        packet = producer.packet_for(request, result, "a" * 64)
        validate_record(packet, check_id="PLT-03", role="normal", environment_ref=request["environment_ref"],
                        target_sha256=request["target_sha256"], source_sha256="a" * 64)
        self.assertIsNone(producer.packet_for(request, {**result, "rows": []}, "a" * 64))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "boot-record.json"
            producer.write_once(path, producer.encoded(packet))
            with self.assertRaises(FileExistsError):
                producer.write_once(path, b"overwritten")
            self.assertEqual(json.loads(path.read_bytes()), packet)

    def test_staged_cost_input_preserves_original_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, staged = root / "source", root / "staged"
            src.mkdir()
            staged.mkdir()
            raw = b'{"model_type":"test"}'
            (src / "config.json").write_bytes(raw)
            entry = {"path": "config.json", "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
            rows = copy_model(src, staged, [entry], 128)
            self.assertEqual((src / "config.json").read_bytes(), raw)
            self.assertEqual((staged / "config.json").read_bytes(), raw + b" " * 128)
            self.assertEqual(rows["config.json"]["bytes"], len(raw) + 128)

    def test_dedicated_pod_is_confined_to_case(self):
        p = supply_lab.engine_pod("test", "img", Path("/approved"), Path("/test/trials"),
                                Path("/test/assets"), Path("/test/journals"))
        spec = p["spec"]
        engine, = spec["containers"]
        mounts = {item["mountPath"]: item for item in engine["volumeMounts"]}
        self.assertTrue(mounts["/models"]["readOnly"])
        self.assertTrue(mounts["/guard-lifecycle"]["readOnly"])
        self.assertTrue(mounts["/case-control"]["readOnly"])
        self.assertIn("--serve", engine["command"])
        self.assertFalse(spec["automountServiceAccountToken"])
        template = supply_lab.stock.UPDATE / "tests/fixtures/aws-handoff-20261026/engine.yaml.template"
        self.assertIn("runtimeClassName: " + spec["runtimeClassName"], template.read_text())
        self.assertEqual(spec["runtimeClassName"], "nvidia")
        self.assertEqual(engine["resources"]["limits"]["nvidia.com/gpu"], "1")
        self.assertEqual(engine["resources"]["limits"]["memory"], "24Gi")

    def test_component_only_pod_has_no_gpu_assignment(self):
        pod = supply_lab.engine_pod("test", "img", Path("/approved"), Path("/job/trials"),
                                    Path("/job/assets"), Path("/job/journals"), physical_gpu=False)
        spec = pod["spec"]
        self.assertNotIn("runtimeClassName", spec)
        container, = spec["containers"]
        self.assertNotIn("nvidia.com/gpu", container["resources"]["limits"])
        self.assertNotIn("nvidia.com/gpu", container["resources"]["requests"])
        self.assertIn({"name": "NVIDIA_VISIBLE_DEVICES", "value": "void"}, container["env"])
