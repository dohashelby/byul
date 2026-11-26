"""Verify the archive links and rank ordering without a cloud account or a live target."""

from hashlib import sha256
from io import BytesIO
import sqlite3
import tarfile
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from guard.models import Evidence, Plan, Report, Result, canonical_json
from tests.builders import T0, environment, policy

import cloud_policy_inventory as inventory


class InventoryTests(unittest.TestCase):
    def test_scope_order_and_absent_runtime_inputs_stay_unverified(self):
        with tempfile.TemporaryDirectory() as temp:
            result = inventory.inventory([Path(temp)])
        self.assertEqual([row["rank"] for row in result["ordered_scope"]], list(range(23, 55)))
        self.assertEqual([row["check_id"] for row in result["ordered_scope"][:4]],
                         ["REQ-05", "PLT-12", "PLT-02", "PLT-06"])
        self.assertEqual([row["check_id"] for row in result["ordered_scope"][-2:]], ["PLT-09", "SUP-13"])
        audited = result["archives"][0]["runtime_policy_inputs"]
        self.assertTrue(all(not row["input_bound"] and row["runtime_status"] == "UNVERIFIED"
                            for row in audited.values()))
        self.assertFalse(result["new_policy_created"])

    def test_tar_reads_fixed_records_and_rejects_linked_record(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            path = directory / "export.tgz"
            known = "export/capture/baseline/environment.json"
            with tarfile.open(path, "w:gz") as archive:
                meta = tarfile.TarInfo(known)
                meta.size = 2
                archive.addfile(meta, BytesIO(b"{}"))
                meta = tarfile.TarInfo("export/arbitrary/token.txt")
                meta.size = 1
                archive.addfile(meta, BytesIO(b"x"))
            self.assertEqual(inventory.extract_known(path), {"capture/baseline/environment.json": b"{}"})
            self.assertEqual(list(directory.iterdir()), [path])
            with tarfile.open(path, "w:gz") as archive:
                meta = tarfile.TarInfo(known)
                meta.type, meta.linkname = tarfile.SYMTYPE, "arbitrary/token.txt"
                archive.addfile(meta)
            with self.assertRaisesRegex(ValueError, "EXPORT_MEMBER_INVALID"):
                inventory.extract_known(path)

    def test_paired_export_reuses_the_bundle_but_keeps_side_metadata_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            for side, contents in (("baseline", b"old"), ("candidate", b"new")):
                (directory / f"{side}-environment.json").write_bytes(contents)
            (directory / "evidence.zip").write_bytes(b"shared")
            exported = inventory.extract_known(directory)
            self.assertEqual(exported["capture/baseline/environment.json"], b"old")
            self.assertEqual(exported["capture/candidate/environment.json"], b"new")
            self.assertEqual({exported[f"capture/{side}/evidence.zip"] for side in inventory.SIDES}, {b"shared"})

    def test_original_evidence_and_result_refs_and_artifact_bytes_are_verified(self):
        env = environment()
        pol = policy()
        plan = Plan(id="PLAN-EXAMPLE", created_at=T0, data_origin="EXAMPLE", mode="audit",
                    inputs={"pack": pol.pack, "environments": [env.ref()], "policy": pol.ref()},
                    inventory_complete={}, items=[]).seal()
        payload = b"fixture artifact bytes"
        digest = sha256(payload).hexdigest()
        evidence = Evidence(id="EVD-EXAMPLE", created_at=T0, data_origin="EXAMPLE", environment=env.ref(),
                            plan=plan.ref(), check_id="REQ-05", side="single",
                            execution={"status": "NOT_RUN", "abort_reason": "NO_POLICY_VALUE: private detail"},
                            normal_control={"attempted": False},
                            artifacts=[{"name": "metadata", "path": "path", "sha256": digest,
                                        "bytes": len(payload), "collected_at": T0, "collector": "fixture"}]).seal()
        result = Result(id="RES-EXAMPLE", created_at=T0, data_origin="EXAMPLE", evidence=evidence.ref(),
                        check_id="REQ-05", side="single",
                        judge={"name": "fixture", "version": "1", "params_sha256": "0" * 64},
                        verdicts={"security": "FAIL", "functional": "UNKNOWN", "performance": "UNKNOWN"}).seal()
        report = Report(id="RPT-EXAMPLE", created_at=T0, data_origin="EXAMPLE", mode="audit", official=False,
                        inputs_manifest=[], pack_review_status="DRAFT", policy_status="DRAFT", by_purpose={},
                        by_area={}, refs=[result.ref(), evidence.ref(), env.ref(), pol.ref(), plan.ref()],
                        by_check=[{"check_id": "REQ-05", "purpose": "fixture", "area": "REQ", "question": "fixture",
                                   "review_order": "reference", "applicability": "APPLICABLE", "selected": True,
                                   "single": {"security": "FAIL", "evidence_ref": evidence.ref(), "result": result.ref(),
                                              "execution_status": "NOT_RUN"}}]).seal()

        def evidence_zip(artifact):
            with sqlite3.connect(":memory:") as database:
                database.execute("CREATE TABLE objects (id, revision, kind, body)")
                for obj in (evidence, result):
                    database.execute("INSERT INTO objects VALUES (?,?,?,?)",
                                     (obj.id, obj.revision, obj.kind, canonical_json(obj.to_dict()).decode()))
                file_bytes = {"store.sqlite": database.serialize(), f"artifacts/{digest}": artifact}
            manifest = {"format": "guard-store-bundle/1",
                        "files": {key: {"bytes": len(value), "sha256": sha256(value).hexdigest()}
                                  for key, value in file_bytes.items()}}
            data = BytesIO()
            with ZipFile(data, "w") as archive:
                archive.writestr("manifest.json", canonical_json(manifest))
                for name, content in file_bytes.items():
                    archive.writestr(name, content)
            return data.getvalue()

        verified = inventory.bound_objects(evidence_zip(payload), report, plan, env)["REQ-05"]
        self.assertEqual(verified["abort_code"], "NO_POLICY_VALUE")
        self.assertEqual(verified["artifacts"][0]["sha256"], digest)
        self.assertNotIn("private detail", str(verified))
        corrupted = inventory.bound_objects(evidence_zip(b"changed but catalogued"), report, plan, env)["REQ-05"]
        self.assertIn("error", corrupted)
