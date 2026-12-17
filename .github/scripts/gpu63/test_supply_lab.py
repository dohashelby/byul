import json
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from guard.executors.supply_boot_contract import CHECK_PROFILES, validate_record
from supply_cost_probe import copy_model
import supply_lab
import supply_producer as producer


class ProducerTests(unittest.TestCase):
    def test_host_retains_closed_pod_files_through_owned_directories(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(supply_lab, "POD_UID", os.geteuid()):
            root = Path(tmp).resolve()
            scratch, session, phase = root / "case-work", "1" * 32, "LIF-02-normal"
            receipt = scratch / "receipts" / session
            case = scratch / "cases" / phase
            receipt.mkdir(parents=True)
            case.mkdir(parents=True)
            (receipt / "producer-receipt.json").write_text('{"published":false}')
            (case / "run.json").write_text("{}")
            (case / "native").mkdir()
            (case / "native" / "native.json").write_text('{"owned":true}')
            outside = root / "outside"
            outside.mkdir()
            (outside / "native.log").write_text("outside sentinel")
            (case / "external").symlink_to(outside, target_is_directory=True)
            (case / "external.log").symlink_to(outside / "native.log")
            self.assertEqual(supply_lab.read_receipt(scratch, session, "producer-receipt.json"), {"published": False})
            os.link(receipt / "producer-receipt.json", receipt / "staging")
            self.assertIsNone(supply_lab.read_receipt(scratch, session, "producer-receipt.json"))
            (receipt / "staging").unlink()
            out = root / "out"
            supply_lab.retain_case_files(scratch, session, phase, out)
            self.assertEqual({str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()},
                             {"producer-receipt.json", "case/run.json", "case/native/native.json"})
            journals = root / "native-journals"
            (journals / session).mkdir(parents=True)
            (journals / session / "pid-1-1.jsonl").write_bytes(b"fixture")
            (journals / session / "alias.jsonl").symlink_to(outside / "native.log")
            (journals / ("2" * 32)).symlink_to(outside, target_is_directory=True)
            archive = root / "journal-export"
            supply_lab.retain_journals(journals, archive)
            self.assertEqual([p.relative_to(archive).as_posix() for p in archive.rglob("*") if p.is_file()],
                             [session + "/pid-1-1.jsonl"])
            with patch.object(supply_lab.os, "fchown") as chown:
                supply_lab.prepare_pod_journal(journals, "4" * 32)
                chown.assert_called_once()
                with self.assertRaises(FileExistsError):
                    supply_lab.prepare_pod_journal(journals, "2" * 32)
                self.assertEqual(chown.call_count, 1)
            (scratch / "receipts" / ("3" * 32)).symlink_to(outside, target_is_directory=True)
            with self.assertRaises(OSError):
                supply_lab.read_receipt(scratch, "3" * 32, "native.log")
            with patch.object(supply_lab, "POD_UID", os.geteuid() + 1), self.assertRaisesRegex(ValueError, "INVALID_POD_DIRECTORY"):
                supply_lab.read_receipt(scratch, session, "producer-receipt.json")

    def test_pod_file_refuses_a_replacement_between_stat_and_open(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(supply_lab, "POD_UID", os.geteuid()):
            root = Path(tmp).resolve()
            (root / "a.log").write_bytes(b"original")
            replacement = root / "other"
            replacement.write_bytes(b"replaced")
            original_open = os.open

            def replace(name, flags, *, dir_fd=None):
                replacement.replace(root / name)
                return original_open(name, flags, dir_fd=dir_fd)

            with supply_lab.pod_directory(root) as fd, patch.object(supply_lab.os, "open", side_effect=replace):
                with self.assertRaisesRegex(ValueError, "POD_FILE_CHANGED"):
                    supply_lab.pod_file(fd, "a.log", 64)
    def test_original_plt05_challenge_requires_a_retained_pair(self):
        request = {"check_id": "PLT-05", "role": "challenge", "session": "1" * 32, "target_sha256": "2" * 64}
        reason = producer.RETAINED_ONLY["PLT-05", "challenge"]
        with self.assertRaisesRegex(ValueError, reason):
            producer.probe_command(request, Path("/unused"))
        with patch.object(producer, "verify_bundle") as verify, self.assertRaisesRegex(ValueError, reason):
            producer.run(request)
        verify.assert_not_called()
        self.assertIsNone(producer.packet_for(request, {}, "a" * 64))

    def test_actual_bundle_and_probe_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reference = root / "ref"
            reference.write_bytes(b"{}")
            archive, sources = supply_lab.bundle(root, reference, engine="vllm")
            tools = root / "tools"
            tools.mkdir()
            for name, data in sources.items():
                (tools / name).write_bytes(data)
            with zipfile.ZipFile(archive) as bundle:
                self.assertIn("supply_native.py", bundle.namelist())
                self.assertEqual(bundle.read("__main__.py"), Path(producer.__file__).read_bytes())
                # The probes' engine profiles (data) and the bundle's engine selection travel with the probes.
                self.assertEqual(bundle.read(supply_lab.ENGINE_PROFILES),
                                 (Path(supply_lab.__file__).parent / supply_lab.ENGINE_PROFILES).read_bytes())
                self.assertEqual(json.loads(bundle.read(supply_lab.ENGINE_SELECTION)),
                                 {"schema": supply_lab.ENGINE_SELECTION_SCHEMA, "engine": "vllm"})
            self.assertEqual(producer.verify_bundle(archive, tools), sha256(archive.read_bytes()).hexdigest())
            for cid, (name, profile) in producer.CASES.items():
                self.assertEqual(profile, CHECK_PROFILES[cid])
                req = {"check_id": cid, "role": "normal", "session": "b" * 32, "native_session": "b" * 32,
                       "native_manifest_sha256": "0" * 64}
                cmd = producer.probe_command(req, root / "case")
                raw = sources["supply_" + name + "_probe.py"].decode()
                for flag in [value for value in cmd if value.startswith("--")]:
                    self.assertIn('"' + flag + '"', raw, (cid, flag))
                self.assertEqual("--native-session" in cmd, cid in producer.NATIVE_CASES)
            # The supply-window case never runs without its native role session.
            with self.assertRaisesRegex(ValueError, "NATIVE_SESSION_REQUIRED"):
                producer.probe_command({"check_id": "SUP-05", "role": "normal", "session": "b" * 32,
                                        "target_sha256": "2" * 64}, root / "case")
            self.assertEqual(producer.WINDOW_ONLY, {"SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11"})
            self.assertIn("supply_substitution_probe.py", sources)
            # SUP-07: the window GPU Pod runs its cache probe from the same bundle.
            self.assertIn("supply_cache_probe.py", sources)
            # SUP-09: the probe, the pinned harmless fixture and the product's cases travel in the bundle.
            self.assertIn("supply_model_code_probe.py", sources)
            for name in ("model-code-cases.json", *supply_lab.MODEL_CODE_ASSETS.values()):
                self.assertIn(name, sources)
                with zipfile.ZipFile(archive) as bundle:
                    self.assertEqual(bundle.read(name), sources[name])
            # SUP-10: the probe, the pinned plugin fixture with its project file and the product's cases.
            self.assertIn("supply_plugin_probe.py", sources)
            for name in ("plugin-cases.json", supply_lab.PLUGIN_PROJECT_ASSET, *supply_lab.PLUGIN_ASSETS.values()):
                self.assertIn(name, sources)
                self.assertEqual(Path(name).name, name)
                with zipfile.ZipFile(archive) as bundle:
                    self.assertEqual(bundle.read(name), sources[name])
            # SUP-11: its probe runs the SUP-09 children over the same bundled cases; no model root.
            self.assertIn("supply_mode_probe.py", sources)
            self.assertNotIn("--model-root", producer.probe_command(
                {"check_id": "SUP-11", "role": "challenge", "session": "b" * 32}, root / "case"))
            # SUP-12: the window sends its role request without a native session; the lab keeps the case too.
            self.assertNotIn("SUP-12", producer.WINDOW_ONLY)
            self.assertEqual(producer.probe_command(
                {"check_id": "SUP-12", "role": "challenge", "session": "b" * 32}, root / "case")[3:], [
                str(producer.TOOLS / "supply_reader_probe.py"), "--role", "challenge",
                "--work-dir", str(root / "case"), "--model-root", "/models"])
            (tools / "supply_reader_probe.py").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                producer.verify_bundle(archive, tools)

    def test_the_bundle_selects_only_an_engine_with_a_profile_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reference = root / "ref"
            reference.write_bytes(b"{}")
            for engine in (None, "tensorrt-llm", "EXAMPLE-unknown"):
                with self.assertRaisesRegex(ValueError, "^SUPPLY_ENGINE_PROFILE_UNAVAILABLE$"):
                    supply_lab.bundle(root, reference, engine=engine)
            self.assertFalse((root / "producer.pyz").exists())
            profiles = (Path(supply_lab.__file__).parent / supply_lab.ENGINE_PROFILES).read_bytes()
            self.assertEqual(supply_lab.engine_selection("vllm", profiles),
                             b'{"engine":"vllm","schema":"byul-supply-engine/1"}')

    def test_the_bundle_carries_the_model_code_cases_of_its_engine(self):
        # 2026-12-17: SGLang's SUP-09·SUP-11 matrix is its own entry (`sglang-config`); vLLM's stays the original.
        from guard.executors.dynamic_code_cpu import ENTRIES, fixtures
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reference = root / "ref"
            reference.write_bytes(b"{}")
            entries = {}
            for engine in ("vllm", "sglang"):
                (root / engine).mkdir()
                _, sources = supply_lab.bundle(root / engine, reference, engine=engine)
                cases = json.loads(sources["model-code-cases.json"])["cases"]
                entries[engine] = [item["case"] for item in cases]
                for name in supply_lab.MODEL_CODE_ASSETS.values():
                    self.assertEqual(sources[name], supply_lab.model_code_assets()[name])
            self.assertEqual(entries["vllm"], fixtures(ENTRIES))
            self.assertEqual(entries["sglang"], fixtures(("autoconfig", "sglang-config")))
            # The original matrix bytes of a vLLM bundle are unchanged.
            self.assertEqual(supply_lab.model_code_assets("vllm"), supply_lab.model_code_assets())

    def test_a_probe_gap_code_reaches_the_receipt_only_without_a_record(self):
        result = {"rows": [], "change": {}, "evidence": {"gap_code": "SUP07_EXAMPLE_GAP"}}
        self.assertEqual(producer.gap_code(result), "SUP07_EXAMPLE_GAP")
        for evidence in ({}, {"gap_code": "free text"}, {"gap_code": 7}, None):
            self.assertIsNone(producer.gap_code({"rows": [], "change": {}, "evidence": evidence}))
        self.assertIsNone(producer.gap_code(None))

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

    def test_plugin_pins_are_read_from_source_without_importing_the_collector(self):
        # The node venv has no dev dependencies; tools.b1_plugin_cpu imports a pytest chain (14th campaign).
        from tools import b1_plugin_cpu as b1
        from guard.executors.plugin_loading import GROUPS
        names = {"FIXTURE_SCOPE", "FIXTURE_SHA256", "FIXTURE_PROJECT_SHA256", "FIXTURE_DIST", "FIXTURE_ENTRYPOINTS"}
        origin, values = supply_lab._tool_constants("b1_plugin_cpu", names, {"GROUPS": GROUPS})
        self.assertEqual(origin.resolve(), Path(b1.__file__).resolve())
        self.assertEqual(values, {name: getattr(b1, name) for name in names})
        with self.assertRaisesRegex(ValueError, "TOOL_CONSTANTS_UNAVAILABLE"):
            supply_lab._tool_constants("b1_plugin_cpu", {"FIXTURE_SCOPE", "NO_SUCH_CONSTANT"})
        with patch.dict("sys.modules", {"tools.lif14_profiler_cpu": None}):  # the pytest chain is unavailable
            assets = supply_lab.plugin_assets()
        self.assertIn("plugin-cases.json", assets)
