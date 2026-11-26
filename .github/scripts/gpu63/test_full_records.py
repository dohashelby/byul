from datetime import timedelta
from pathlib import Path
import tempfile
import unittest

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

    def test_original_role_files_roundtrip_through_both_product_versions(self):
        image = "registry.example/test@sha256:" + "a" * 64
        for side, version in stock.RELEASES.items():
            env = environment(engine={"name": "vllm", "version": version, "image_digest": image})
            with self.subTest(side=side), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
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
                (root / "normal.json").write_bytes(b"{}")
                rejected = supply.bind_inputs({}, [config_path], self.pack, env, self.pol, side)
                self.assertTrue(all(r["rejected"] and r["status"] == "NO_FULL_ROLE_INPUT"
                                    for r in rejected["rows"].values()))
