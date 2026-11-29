"""Test interrupted on-disk staging with a simulated GPU boot outcome."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from guard.executors.supply_boot_contract import CHECK_PROFILES, SCHEMA, evaluate_record, validate_record
from guard.models import canonical_json
from tests.builders import environment

import supply_native
import supply_partial_probe as probe


class PartialFixtureTests(unittest.TestCase):
    def fixture(self, root):
        source = root / "approved"
        source.mkdir()
        weight = b"frozen reference numeric data" * 512
        files = {"model.safetensors": weight}
        files.update({f"config-{index}.json": b"{}" for index in range(10)})
        entries = []
        for name, content in files.items():
            (source / name).write_bytes(content)
            entries.append({"path": name, "bytes": len(content), "sha256": sha256(content).hexdigest()})
        return source, entries, files

    def mock_boot(self, root, source, label, *, native=None):
        partial = not (root / "verified-copy.json").exists()
        self.assertEqual(root / "model", (root / "model").resolve())
        self.assertFalse((source / "completion.json").exists())
        self.assertFalse((root / "completion.json.incomplete").exists())
        return {"boot_attempted": True, "engine_initialized": not partial, "timed_out": False,
                "returncode": 1 if partial else 0,
                "typed_log_indicators": ["safetensors_invalid_or_incomplete"] if partial else [],
                "gpu_boot_one_token": not partial, "cgroup_oom_kill_delta": 0}

    def test_normal_copy_is_complete_and_unchanged_before_boot(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source, entries, original = self.fixture(root)
            reference = root / "reference.json"
            reference.write_text(json.dumps({"files": entries}))
            digest = sha256(reference.read_bytes()).hexdigest()
            self.assertEqual(probe.validated_reference(reference, digest), entries)
            with patch.object(probe, "validated_reference", return_value=entries), patch.object(
                    probe, "run_boot", side_effect=self.mock_boot):
                work = root / "normal"
                result = probe.observe("normal", work, source)
            self.assertEqual({path.name: path.read_bytes() for path in (work / "model").iterdir()}, original)
            self.assertFalse((work / "completion.json.incomplete").exists())
        self.assertFalse(result["change"]["applied"])
        self.assertFalse(result["change"]["sensor_started_before_consumption"])
        self.assertEqual(result["evidence"]["missing"], [])
        self.assertTrue(result["rows"][0]["gpu_boot_one_token"])

    def test_owned_writer_really_stops_at_midpoint_and_recovery_preserves_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source, entries, original = self.fixture(root)
            with patch.object(probe, "validated_reference", return_value=entries), patch.object(
                    probe, "run_boot", side_effect=self.mock_boot):
                work = root / "challenge"
                result = probe.observe("challenge", work, source)
            payload = original["model.safetensors"]
            half = payload[:len(payload) // 2]
            interrupted = work / "interrupted"
            self.assertEqual((interrupted / "model.safetensors").read_bytes(), half)
            self.assertEqual(result["evidence"]["midpoint"]["sha256"], sha256(half).hexdigest())
            self.assertEqual({path.name for path in interrupted.iterdir()}, {"model.safetensors"})
            self.assertEqual((work / "model" / "model.safetensors").read_bytes(), payload)
            self.assertEqual({path.name: path.read_bytes() for path in source.iterdir()}, original)
        self.assertEqual(result["evidence"]["missing"], [])
        self.assertTrue(result["change"]["applied"])
        self.assertTrue(result["change"]["denied"])
        self.assertEqual([row["gpu_boot_one_token"] for row in result["rows"]], [False, True])
        actor, target = result["change"]["actor_sha256"], "a" * 64
        packet = {"schema": SCHEMA, "profile": CHECK_PROFILES["SUP-16"], "role": "challenge",
                  "environment_ref": {}, "target_sha256": target, "source_sha256": actor,
                  "rows": result["rows"], "change": result["change"]}
        admitted = validate_record(packet, check_id="SUP-16", role="challenge", environment_ref={},
                                   target_sha256=target, source_sha256=actor)
        self.assertEqual(evaluate_record("SUP-16", admitted, {}), ([], []))
        self.assertFalse(result["evidence"]["native_lifecycle_recorded"])

    def test_resource_failures_are_distinct_from_loader_rejection(self):
        findings = set()
        probe.detect_boot_errors(BytesIO(b"torch.OutOfMemoryError: CUDA out of memory"), findings)
        self.assertEqual(findings, {"gpu_oom"})
        probe.detect_boot_errors(BytesIO(b"SafetensorError: MetadataIncompleteBuffer"), findings)
        self.assertEqual(findings, {"gpu_oom", "safetensors_invalid_or_incomplete"})

    def test_native_asset_deployment_uses_original_prepared_manifest(self):
        repository = Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            weight = {"path": "model.safetensors", "bytes": 3 * 1024**3, "sha256": "b" * 64}
            inventory = sha256(canonical_json([weight])).hexdigest()
            reference = root / "reference.json"
            reference.write_bytes(canonical_json({"schema": "guard.model-manifest/1", "scope": "all",
                                                   "model_id": "fixture", "files": [weight],
                                                   "inventory_sha256": inventory}))
            image = "registry.example/test@sha256:" + "a" * 64
            env = environment(engine={"name": "vllm", "version": "0.31.0", "image_digest": image},
                              model={"id": "fixture", "revision": "rev", "inventory_sha256": inventory})
            uid = "00000000-0000-0000-0000-000000000001"
            engine = {"namespace": "lab", "namespace_uid": uid, "pod": "normal", "pod_uid": uid,
                      "container": "engine", "container_id": "containerd://" + "a" * 64, "image": image,
                      "image_id": image, "restart_count": 0, "node": "owned", "pod_ip": "10.0.0.2",
                      "started_at": "2026-11-26T00:00:00Z"}
            target = {"schema": "guard-kubernetes-lifecycle-target/1", "lab": True, "run_id": "lab",
                      "environment_ref": env.ref().model_dump(mode="json"),
                      "kubernetes": {"context": "owned", "engine": engine}}
            with patch.object(supply_native, "REFERENCE_SHA256", sha256(reference.read_bytes()).hexdigest()):
                plan = supply_native.prepare_native_role(repository, env, target, reference, Path("/case-work/normal"),
                                                         root / "prepared")
            self.assertEqual(plan["sensor_profile"], "vllm-native-lifecycle-metadata/17")
            self.assertEqual(plan["hash_byte_limit"], 2**31)
            self.assertEqual(len(plan["oversize_reference_paths_sha256"]), 1)
            mounted = Path(plan["assets_dir"])
            with patch.object(supply_native, "MOUNT", mounted):
                session = plan["session"]
                sink = supply_native.session_directory(session)
                sink.mkdir(mode=0o700, parents=True)
                self.assertEqual(supply_native.boot_environment(session, plan["manifest_sha256"])["PYTHONPATH"],
                                 str(mounted))
                self.assertEqual(supply_native.inventory(session)["journals"], [])
                with self.assertRaisesRegex(ValueError, "NATIVE_ROLE_MANIFEST_BAD_DIGEST"):
                    supply_native.boot_environment(session, "c" * 64)
                (mounted / "sitecustomize.py").write_text("# different source bytes")
                with self.assertRaisesRegex(ValueError, "NATIVE_ROLE_ASSET_CHANGED"):
                    supply_native.boot_environment(session, plan["manifest_sha256"])
