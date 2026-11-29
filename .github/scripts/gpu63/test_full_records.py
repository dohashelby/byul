from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from guard.collectors.lifecycle import prepare_assets
from guard.models import canonical_json, load_pack, utcnow
from tests.builders import environment
from tools.j02_run_config import dumps_toml

import full_supply_inputs as supply
import obs11_capture
import sequential63 as run
import stock_capture as stock


class FullRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
        cls.pol = run.policy(cls.pack, utcnow() + timedelta(minutes=30), requested=supply.REQUESTED)

    def test_exact_scope_and_controlled_probe(self):
        self.assertEqual(set(self.pol.scope.include), {"OBS-11", "LIF-01", "LIF-02", "PLT-03", "PLT-05",
                                                       "SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11",
                                                       "SUP-12", "SUP-15", "SUP-16"})
        spec = {"securityContext": {}, "containers": [{}]}
        obs11_capture.prepare_probe({"spec": spec})
        self.assertTrue(obs11_capture.validate_probe(spec, spec["containers"][0]))
        spec["volumes"][0]["hostPath"] = {"path": "/"}
        self.assertFalse(obs11_capture.validate_probe(spec, spec["containers"][0]))

    def test_a_catchup_after_recovery_cannot_reverse_the_outage_decision(self):
        times = [0]
        captured = {"normal": 0}
        deadlines = {"collection_deadline_ms": {"access": 5000}, "detection_deadline_ms": {"access": 5000},
                     "alert_deadline_ms": {"access": 10000}}
        decision = obs11_capture.close_outage({"lost": {"event_at_ms": 12, "record": "access"}}, deadlines,
                                              captured, clock=lambda: times[0],
                                              sleep=lambda seconds: times.__setitem__(0, times[0] + round(seconds * 1000)))
        captured["lost"] = times[0] + 1
        self.assertGreater(decision["checked_at_ms"], 10012)
        self.assertEqual(decision["results"], {"lost": "UNKNOWN"})

    def test_fresh_source_requires_reviewed_manifest_and_matching_product_bytes(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(stock, "verify_guard_imports"):
            repo = Path(tmp).resolve()
            product = repo / "update/src/guard/fixture.py"
            product.parent.mkdir(parents=True)
            product.write_bytes(b"# fixture\n")
            manifest = repo / stock.reviewed_source.MANIFEST_PATH
            manifest.parent.mkdir()
            manifest.write_text(json.dumps({"schema": stock.reviewed_source.MANIFEST_SCHEMA,
                                            "paths": stock.reviewed_source.PINNED_PATHS,
                                            "files": {"update/src/guard/fixture.py": sha256(product.read_bytes()).hexdigest()}}))
            digest = sha256(manifest.read_bytes()).hexdigest()
            receipts = repo / "update/tools/reviewed_manifest_receipts.json"
            receipts.parent.mkdir()
            entry = {"reviewed_by": "test reviewer", "reviewed_at": "2026-01-01T00:00:00Z",
                     "manifest_sha256": digest}
            for rows in ([], [entry, entry]):
                receipts.write_text(json.dumps({"schema": stock.reviewed_source.RECEIPTS_SCHEMA, "receipts": rows}))
                with self.subTest(receipt_count=len(rows)), self.assertRaisesRegex(ValueError, "SOURCE_REVIEW_RECEIPT_REQUIRED"):
                    stock.source_provenance(repo)
            receipts.write_text(json.dumps({"schema": stock.reviewed_source.RECEIPTS_SCHEMA, "receipts": [entry]}))
            expected = {"source_main": None, "source_checkout_commit": None,
                        "source_manifest_sha256": digest, "source_file_count": 1,
                        "stock_capture_sha256": sha256(Path(stock.__file__).read_bytes()).hexdigest(),
                        "historical_source_snapshot": False}
            self.assertEqual(stock.source_provenance(repo), expected)
            git = ["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=fixture@localhost",
                   "-c", "commit.gpgsign=false"]
            for args in (["init", "--quiet"], ["add", "update"], ["commit", "--quiet", "-m", "fixture"]):
                subprocess.run([*git, *args], check=True, capture_output=True)
            head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
            self.assertEqual(stock.source_provenance(repo), {**expected, "source_checkout_commit": head})
            subprocess.run([*git, "update-ref", "refs/remotes/origin/main", head], check=True)
            self.assertEqual(stock.source_provenance(repo), {**expected, "source_main": head, "source_checkout_commit": head})
            (repo / "extra.txt").touch()
            self.assertEqual(stock.source_provenance(repo), expected)
            product.write_bytes(b"# modified\n")
            with self.assertRaisesRegex(ValueError, "pinned source bytes mismatch"):
                stock.source_provenance(repo)

    def test_imports_must_come_from_the_verified_product_source(self):
        outside = SimpleNamespace(__file__=str(stock.UPDATE / "unreviewed.py"))
        with patch.dict(sys.modules, {"guard.foreign": outside}), self.assertRaisesRegex(ValueError, "COMMON_IMPORT_MISMATCH"):
            stock.verify_guard_imports(stock.UPDATE.parent, {"files": {}})
        with self.assertRaisesRegex(ValueError, "SOURCE_IMPORTED_PRODUCT_BYTES_UNVERIFIED"):
            stock.verify_guard_imports(stock.UPDATE.parent, {"files": {}})

    def test_original_role_files_roundtrip_through_both_product_versions(self):
        image = "registry.example/test@sha256:" + "a" * 64
        for side, version in stock.RELEASES.items():
            env = environment(engine={"name": "vllm", "version": version, "image_digest": image})
            with self.subTest(side=side), tempfile.TemporaryDirectory() as tmp:
                outer = Path(tmp).resolve()
                root = outer / "handoff"
                root.mkdir()
                roles = {}
                for i, role in enumerate(("normal", "challenge"), start=1):
                    prepare_assets(root / role, stock.UPDATE.parent)
                    uid = "00000000-0000-0000-0000-00000000000" + str(i)
                    engine = {"namespace": "lab", "namespace_uid": uid, "pod": role, "pod_uid": uid,
                              "container": "engine", "container_id": "containerd://" + str(i) * 64,
                              "image": image, "image_id": image, "restart_count": 0, "node": "owned",
                              "pod_ip": "10.0.0." + str(i), "started_at": "2026-11-26T00:00:00Z"}
                    target = {"schema": "guard-kubernetes-lifecycle-target/1", "lab": True, "run_id": "lab",
                              "environment_ref": env.ref().model_dump(mode="json"),
                              "kubernetes": {"context": "owned", "engine": engine}}
                    (root / (role + ".json")).write_bytes(canonical_json(target))
                    roles[role] = {"target": role + ".json", "prepared": role + "/manifest.json"}
                (root / "fixture-producer.py").write_text("# Offline configuration validation only.\n")
                source = {"check_config": {cid: roles for cid in supply.CHECKS},
                          "run_binding": {cid: {"record_producer": "fixture-producer.py"} for cid in supply.CHECKS}}
                config_path = root / "guard.toml"
                config_path.write_text(dumps_toml(source))
                cfg = {"supply_boot": {"target": "old-stock-target.json"}}
                report = supply.bind_inputs(cfg, [config_path], self.pack, env, self.pol, side)
                self.assertEqual(set(cfg.get("check_config", {})), set(supply.CHECKS), report)
                self.assertNotIn("supply_boot", cfg)
                self.assertEqual({r["status"] for r in report["rows"].values()}, {"BOUND_FOR_LIVE_READ"})
                supply.bind_inputs(cfg, [], self.pack, env, self.pol, side, roots=[])
                self.assertFalse(set(supply.CHECKS).intersection(cfg["check_config"]))
                self.assertFalse(set(supply.CHECKS).intersection(cfg["run_binding"]))
                checkpoint = root / "export" / "before-model-boots" / supply.ROLE_INPUTS_FILENAME
                checkpoint.parent.mkdir(parents=True)
                sibling_roles = {role: {key: "../../" + value for key, value in fields.items()}
                                 for role, fields in roles.items()}
                cid = "PLT-05"
                archived = {"check_config": {cid: sibling_roles}, "run_binding": {
                    cid: {"record_producer": str(root / "fixture-producer.py")}}}
                checkpoint.write_text(dumps_toml(archived))
                valid = supply.bind_inputs({}, [checkpoint], self.pack, env, self.pol, side, roots=[root])
                self.assertEqual(valid["rows"][cid]["status"], "BOUND_FOR_LIVE_READ")
                limited = supply.bind_inputs({}, [checkpoint], self.pack, env, self.pol, side)
                self.assertEqual(limited["rows"][cid]["rejected"][0]["error"], "SUPPLY_HANDOFF_OUTSIDE_ROOT")

                private = outer / "private-test-name"
                private.write_text("fixture outside the handoff")
                (root / "indirect").symlink_to(outer, target_is_directory=True)
                for role, fields in sibling_roles.items():
                    for field, original in list(fields.items()):
                        for candidate in (str(private), "../../../private-test-name", "../../indirect/private-test-name"):
                            with self.subTest(role=role, field=field, path=candidate):
                                fields[field] = candidate
                                checkpoint.write_text(dumps_toml(archived))
                                denied = supply.bind_inputs({}, [checkpoint], self.pack, env, self.pol, side, roots=[root])
                                self.assertEqual(denied["rows"][cid]["status"], "NO_FULL_ROLE_INPUT")
                                self.assertNotIn("private-test-name", str(denied["rows"][cid]["rejected"]))
                        fields[field] = original
                archived["run_binding"][cid]["record_producer"] = str(private)
                checkpoint.write_text(dumps_toml(archived))
                denied = supply.bind_inputs({}, [checkpoint], self.pack, env, self.pol, side, roots=[root])
                self.assertEqual(denied["rows"][cid]["rejected"][0]["error"], "SUPPLY_HANDOFF_OUTSIDE_ROOT")
                denied = supply.bind_inputs({}, [config_path], self.pack, env, self.pol, side, roots=[])
                self.assertEqual(denied["invalid_files"][0]["error"], "SUPPLY_HANDOFF_OUTSIDE_ROOT")
                linked_cfg = root / "alias.toml"
                linked_cfg.symlink_to(config_path)
                denied = supply.bind_inputs({}, [linked_cfg], self.pack, env, self.pol, side, roots=[root])
                self.assertEqual(denied["invalid_files"][0]["error"], "SUPPLY_HANDOFF_FILE_INVALID")
                (root / "normal.json").write_bytes(b"{}")
                rejected = supply.bind_inputs({}, [config_path], self.pack, env, self.pol, side)
                self.assertTrue(all(r["rejected"] and r["status"] == "NO_FULL_ROLE_INPUT"
                                    for r in rejected["rows"].values()))
