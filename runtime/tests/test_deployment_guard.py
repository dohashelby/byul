from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone, timedelta
import hashlib
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from dataclasses import replace
from types import SimpleNamespace
from serving_runtime.operations.bundle_tools import StatusMismatch, StatusUnavailable, _checked_status, _normal_canary
from contextlib import nullcontext

try:
    from guard.models.enums import DataOrigin, Side, Verdict
    from guard.models.objects import Environment, Evidence, Result, Plan, Policy
    from guard.models.checkdef import load_pack
    from guard.models.hashing import canonical_json
except ImportError:
    Verdict = None

from serving_runtime.bridge_update.deployment_guard import _verify_body_binding, verify_deployment_guard
from serving_runtime.policy.policy_bundle import VerifiedPolicyBundle, VerifiedBundleFile
from serving_runtime.operations.bundle_tools import BundleStateChanged, apply_bundle, deploy_bundle

NOW = datetime(2026, 11, 6, tzinfo=timezone.utc)
SHA = "a" * 64


@unittest.skipIf(Verdict is None, "UPDATE package is required for the deployment guard profile")
class DeploymentGuardTest(unittest.TestCase):
    def test_body_boundary_evidence_is_bound_to_compiled_policy_and_target(self):
        files = {item.role: item for item in self.bundle.files}
        target, policy = files["target"], files["gateway_policy"]
        config = {"profile": "gateway-http-body-boundary-v1", "gateway_http_body_max_bytes": 4096, "scope": {
            "bundle_id": self.bundle.bundle_id, "bundle_sha256": self.bundle.sha256,
            "policy_sha256": policy.sha256, "target_id": self.bundle.target_ref, "target_sha256": target.sha256,
            "expected_engine_pod_uids": ["7fe14bf3-9c69-4eee-8a4f-3ccc498d034a"],
        }}
        artifact = {"profile": config["profile"], "gateway_http_body_max_bytes": 4096,
                    "scope": True, "execution_config": config}

        def verify(document, executor_config, maximum=4096):
            executor = SimpleNamespace(config_sha256=hashlib.sha256(canonical_json(executor_config)).hexdigest())
            _verify_body_binding(
                canonical_json(document), executor, self.bundle, target, policy, maximum, canonical_json,
            )

        verify(artifact, config)
        for field in ("policy_sha256", "target_sha256", "bundle_sha256"):
            with self.subTest(field=field):
                other = copy.deepcopy(config)
                other["scope"][field] = "c" * 64
                with self.assertRaisesRegex(ValueError, "does not match"):
                    verify({**artifact, "execution_config": other}, other)
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(artifact, {})
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(artifact, config, maximum=8192)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = {
            "schema_version": "runtime-target/1.0",
            "target_id": "engine",
            "engine": {"kind": "vllm", "version": "0.31.0", "image_digest": "sha256:" + SHA},
            "model": {"id": "m", "revision": "revision1"},
            "kubernetes": {
                "context": "context",
                "namespace": "namespace",
                "container": "engine",
                "selector": {"app": "engine"},
            },
        }
        self.policy = {
            "schema_version": "runtime-mvp/1.1",
            "policy_id": "p",
            "policy_version": "1",
            "target_id": "engine",
            "approval_ref": "approval1",
            "allowed_models": ["m"],
            "output_default_tokens": 8,
            "output_max_tokens": 16,
            "max_body_bytes": 4096,
        }
        files = []
        for role, doc in (("target", self.target), ("gateway_policy", self.policy)):
            raw = json.dumps(doc).encode()
            files.append(
                VerifiedBundleFile(
                    role,
                    role + ".json",
                    str(self.root / role),
                    doc["schema_version"],
                    hashlib.sha256(raw).hexdigest(),
                    len(raw),
                    raw,
                )
            )
        self.bundle = VerifiedPolicyBundle(
            "test",
            "b" * 64,
            {"policy_id": "p", "policy_version": "1", "sha256": "c" * 64},
            "engine",
            tuple(files),
            NOW.isoformat(),
        )
        self.approvals = self.root / "approvals.json"
        self.approvals.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-policy-approvals/1.0",
                    "entries": [
                        {
                            "policy_id": "p",
                            "policy_version": "1",
                            "sha256": files[1].sha256,
                            "approval_ref": "approval1",
                            "approved_at": (NOW - timedelta(days=1)).isoformat(),
                            "valid_until": (NOW + timedelta(days=1)).isoformat(),
                        }
                    ],
                }
            )
        )
        common = {"created_at": NOW, "data_origin": "MEASURED"}
        self.env = Environment(
            id="env1",
            engine={"name": "vllm", "version": "0.31.0", "image_digest": "sha256:" + SHA},
            model={"id": "m", "revision": "revision1", "inventory_sha256": "d" * 64},
            **common,
        ).seal()
        self.pack_ref = {"kind": "PACK", "id": "PACK-BASELINE", "revision": 33, "sha256": "e" * 64}
        self.plan = Plan(
            id="plan1",
            mode="audit",
            inputs={
                "pack": self.pack_ref,
                "environments": [self.env.ref()],
                "policy": {"kind": "POL", "id": "p", "revision": 1, "sha256": "f" * 64},
            },
            items=[
                {
                    "check_id": "SUP-03",
                    "check_revision": 1,
                    "applicability": "APPLICABLE",
                    "reason": "required",
                    "selected": True,
                    "priority": "P0",
                    "executor": "existing",
                }
            ],
            inventory_complete={},
            **common,
        ).seal()
        self.evd = Evidence(
            id="evd1",
            plan=self.plan.ref(),
            check_id="SUP-03",
            side="candidate",
            environment=self.env.ref(),
            execution={
                "status": "COMPLETED",
                "executor": {"name": "existing", "version": "1", "config_sha256": SHA},
                "started_at": NOW - timedelta(minutes=5),
                "finished_at": NOW - timedelta(minutes=1),
            },
            normal_control={"attempted": True, "succeeded": True},
            **common,
        ).seal()
        self.res = Result(
            id="res1",
            evidence=self.evd.ref(),
            check_id="SUP-03",
            side="candidate",
            judge={"name": "existing", "version": "1", "params_sha256": SHA},
            verdicts={"security": "PASS", "functional": "PASS", "performance": "UNKNOWN"},
            verification_level="MEASURED",
            **common,
        ).seal()
        self.check = {
            "result_path": str(self.root / "res.json"),
            "result_ref": self.res.ref().model_dump(mode="json"),
            "evidence_path": str(self.root / "evd.json"),
            "environment_path": str(self.root / "env.json"),
            "plan_path": str(self.root / "plan.json"),
        }
        self.guard = {
            "schema_version": "runtime-deployment-guard/1.0",
            "approvals_path": str(self.approvals),
            "pack_ref": self.pack_ref,
            "required_checks": {"CHK-SUP-003": "SUP-03"},
            "max_evidence_age_s": 3600,
            "records": [
                {
                    "bundle_sha256": self.bundle.sha256,
                    "target_sha256": files[0].sha256,
                    "model_inventory_sha256": "d" * 64,
                    "valid_from": (NOW - timedelta(days=1)).isoformat(),
                    "valid_until": (NOW + timedelta(days=1)).isoformat(),
                    "revoked": False,
                    "checks": {"CHK-SUP-003": self.check},
                    "artifact_root": str(self.root),
                }
            ],
        }
        self.path = self.root / "guard.json"
        self.save()

    def save(self):
        for name, obj in (("res", self.res), ("evd", self.evd), ("env", self.env), ("plan", self.plan)):
            (self.root / (name + ".json")).write_text(json.dumps(obj.to_dict()))
        self.path.write_text(json.dumps(self.guard))

    def verify(self):
        return verify_deployment_guard(self.bundle, str(self.path), now=NOW)

    def prepare_bound_audit_fixture(self):
        pack_path = Path(__file__).resolve().parents[2] / "update/packs/PACK-BASELINE"
        pack = load_pack(pack_path)
        definition = pack.checks["REQ-08"]
        update_policy = Policy(
            id="fixture-update-policy", data_origin="DECLARED", created_at=NOW,
            status="CONFIRMED", pack=pack.ref(), confirmed_by="local fixture", confirmed_at=NOW,
            source_document_sha256=self.bundle.policy_ref["sha256"],
        ).seal()
        policy_path = self.root / "update-policy.json"
        policy_path.write_text(json.dumps(update_policy.to_dict()))
        plan_item = self.plan.items[0].model_copy(update={
            "check_id": definition.id, "check_revision": definition.revision, "executor": definition.executor,
        })
        self.plan = self.plan.model_copy(update={
            "items": [plan_item],
            "inputs": self.plan.inputs.model_copy(update={"policy": update_policy.ref(), "pack": pack.ref()}),
            "data_origin": DataOrigin.DECLARED,
        }).seal()
        self.evd = self.evd.model_copy(update={
            "plan": self.plan.ref(), "side": Side.single, "check_id": definition.id,
            "execution": self.evd.execution.model_copy(update={"executor": self.evd.execution.executor.model_copy(
                update={"name": definition.executor}
            )}),
        }).seal()
        self.res = self.res.model_copy(update={
            "evidence": self.evd.ref(), "check_id": definition.id, "side": Side.single,
            "data_origin": DataOrigin.DECLARED,
            "judge": self.res.judge.model_copy(update={
                "name": definition.judge.plugin,
                "params_sha256": hashlib.sha256(canonical_json(definition.judge.params)).hexdigest(),
            }),
        }).seal()
        self.check["result_ref"] = self.res.ref().model_dump(mode="json")
        self.guard.update(
            schema_version="runtime-deployment-guard/1.1", pack_path=str(pack_path),
            pack_ref=pack.ref().model_dump(mode="json"), required_checks={definition.framework_id: definition.id},
        )
        self.guard["records"][0].update(update_policy_path=str(policy_path), checks={definition.framework_id: self.check})
        self.save()
        return definition, update_policy, policy_path

    def test_bound_guard_checks_policy_source_and_active_pack_definition(self):
        definition, update_policy, policy_path = self.prepare_bound_audit_fixture()
        self.assertEqual(self.verify()["results"][definition.framework_id], self.check["result_ref"])
        changed_policy = update_policy.model_copy(update={"source_document_sha256": "1" * 64}).seal()
        policy_path.write_text(json.dumps(changed_policy.to_dict()))
        with self.assertRaisesRegex(ValueError, "approved bundle source"):
            self.verify()
        policy_path.write_text(json.dumps(update_policy.to_dict()))
        for framework, internal in (("CHK-SUP-014", "SUP-14"), (definition.framework_id, "PLT-10")):
            self.guard["required_checks"] = {framework: internal}
            self.guard["records"][0]["checks"] = {framework: self.check}
            self.save()
            with self.assertRaisesRegex(ValueError, "active UPDATE executor and judge"):
                self.verify()

    def test_bound_guard_rejects_a_wrong_side_or_judge_even_if_objects_are_sealed(self):
        self.prepare_bound_audit_fixture()
        original_result, original_evidence = self.res, self.evd
        self.evd = self.evd.model_copy(update={"side": Side.baseline}).seal()
        self.res = self.res.model_copy(update={"side": Side.baseline, "evidence": self.evd.ref()}).seal()
        self.check["result_ref"] = self.res.ref().model_dump(mode="json")
        self.save()
        with self.assertRaisesRegex(ValueError, "different policy or deployment side"):
            self.verify()

        self.evd = original_evidence
        self.res = original_result.model_copy(update={
            "judge": original_result.judge.model_copy(update={"params_sha256": "1" * 64}),
        }).seal()
        self.check["result_ref"] = self.res.ref().model_dump(mode="json")
        self.save()
        with self.assertRaisesRegex(ValueError, "definition does not match pinned pack"):
            self.verify()

    def test_bound_guard_preserves_declared_approval_and_requires_measured_verification(self):
        self.prepare_bound_audit_fixture()
        self.verify()
        result = self.res
        for changes in ({"data_origin": DataOrigin.MEASURED}, {"verification_level": DataOrigin.DECLARED}):
            with self.subTest(changes=changes):
                self.res = result.model_copy(update=changes).seal()
                self.check["result_ref"] = self.res.ref().model_dump(mode="json")
                self.save()
                with self.assertRaisesRegex(ValueError, "required measured security PASS unavailable"):
                    self.verify()

    def test_existing_sealed_refs_and_current_approval_pass(self):
        self.assertEqual(self.verify()["state"], "verified")
        self.assertEqual(self.verify()["results"]["CHK-SUP-003"], self.check["result_ref"])

    def test_missing_revoked_expired_target_and_pack_mismatch(self):
        original = copy.deepcopy(self.guard)
        changes = [
            lambda g: g["records"][0].update(revoked=True),
            lambda g: g["records"][0].update(valid_from=None),
            lambda g: g["records"][0].update(artifact_root=None),
            lambda g: g["records"][0].update(model_inventory_sha256="invalid"),
            lambda g: g["records"][0].update(valid_until=NOW.isoformat()),
            lambda g: g["records"][0].update(target_sha256="0" * 64),
            lambda g: g.update(required_checks={"CHK-SUP-014": "SUP-14"}),
            lambda g: g["pack_ref"].update(revision=32),
            lambda g: g["records"][0]["checks"]["CHK-SUP-003"]["result_ref"].update(revision=2),
        ]
        for mutate in changes:
            self.guard = copy.deepcopy(original)
            mutate(self.guard)
            self.save()
            with self.assertRaises(ValueError):
                self.verify()

    def test_required_binary_v3_pass_needs_positive_evidence(self):
        from guard.models.enums import SecurityFailureTag

        self.prepare_bound_audit_fixture()
        baseline = self.res.model_dump(mode="json")
        baseline.update(verdict_version="binary-v3", security_verdict_version="binary-v1",
                        security_impact="MEDIUM", verdicts={"security": "PASS"})
        for tag in (None, *SecurityFailureTag):
            with self.subTest(reason=tag):
                data = dict(baseline, security_reason_tags=[] if tag is None else [tag])
                self.res = Result.model_validate(data).seal()
                self.check["result_ref"] = self.res.ref().model_dump(mode="json")
                self.save()
                if tag is None:
                    self.verify()
                else:
                    with self.assertRaisesRegex(ValueError, "PASS unavailable"):
                        self.verify()

    def test_required_result_cannot_hide_a_failed_axis_behind_security_pass(self):
        self.prepare_bound_audit_fixture()
        baseline = self.res
        self.verify()
        for axis in ("functional", "performance"):
            with self.subTest(axis=axis):
                verdicts = baseline.verdicts.model_copy(update={axis: Verdict("FAIL")})
                self.res = baseline.model_copy(update={"verdicts": verdicts}).seal()
                self.check["result_ref"] = self.res.ref().model_dump(mode="json")
                self.save()
                with self.assertRaisesRegex(ValueError, axis):
                    self.verify()

    def test_fail_unknown_stale_wrong_engine_and_tampered_evidence_rejected(self):
        for verdict in ("FAIL", "UNKNOWN"):
            self.res = self.res.model_copy(
                update={"verdicts": self.res.verdicts.model_copy(update={"security": Verdict(verdict)})}
            ).seal()
            self.check["result_ref"] = self.res.ref().model_dump(mode="json")
            self.save()
            with self.assertRaisesRegex(ValueError, "PASS unavailable"):
                self.verify()
        # Restore full setup to isolate the stale interval from verdict checks.
        self.setUp()
        self.guard["max_evidence_age_s"] = 1
        self.save()
        with self.assertRaisesRegex(ValueError, "stale"):
            self.verify()
        self.guard["max_evidence_age_s"] = 3600
        self.save()
        raw = json.loads((self.root / "evd.json").read_text())
        raw["execution"]["status"] = "ABORTED"
        (self.root / "evd.json").write_text(json.dumps(raw))
        with self.assertRaises(ValueError):
            self.verify()

    def test_current_approval_removal_and_unreadable_source_never_fallback(self):
        self.verify()
        self.approvals.write_text('{"schema_version":"runtime-policy-approvals/1.0","entries":[]}')
        with self.assertRaisesRegex(ValueError, "current external"):
            self.verify()
        self.approvals.unlink()
        with self.assertRaisesRegex(ValueError, "current external"):
            self.verify()

    def apply_fixture(self):
        from test_bundle_tools import _a4_root_lstat

        owner = patch("serving_runtime.operations.bundle_tools.Path.lstat", _a4_root_lstat(self.root))
        owner.start()
        self.addCleanup(owner.stop)
        for name in ("test", "previous"):
            (self.root / name).mkdir()
        (self.root / "current").symlink_to("previous")
        previous = replace(self.bundle, bundle_id="previous", sha256="9" * 64)

        def verified(path):
            return previous if Path(path).name == "previous" else self.bundle

        return previous, verified

    def apply(self, **kwargs):
        token_file = self.root / "tokens.env"
        token_file.write_text("RUNTIME_VIEWER_TOKEN=viewer-test\nRUNTIME_INFERENCE_TOKEN=inference-test\n")
        token_file.chmod(0o600)
        return deploy_bundle(
            None,
            str(self.root),
            "context",
            "namespace",
            "http://127.0.0.1:9000",
            str(token_file),
            existing="test",
            deployment_guard_path=str(self.path),
            **kwargs,
        )

    def test_apply_fails_before_switch_when_current_evidence_unavailable(self):
        previous, verified = self.apply_fixture()
        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verified),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch(
                "serving_runtime.bridge_update.deployment_guard.verify_deployment_guard",
                side_effect=ValueError("revoked"),
            ),
            patch("serving_runtime.operations.bundle_tools._run") as run,
        ):
            with self.assertRaisesRegex(ValueError, "revoked"):
                self.apply()
            run.assert_not_called()
        self.assertEqual((self.root / "current").readlink(), Path("previous"))

    def test_rollback_rechecks_current_authority_and_does_not_revive_revoked_previous(self):
        previous, verified = self.apply_fixture()
        guarded = []

        def authority(bundle, path):
            guarded.append(bundle.bundle_id)
            if bundle.bundle_id == "previous":
                raise ValueError("previous now revoked")
            return {"state": "verified"}

        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verified),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard", side_effect=authority),
            patch("serving_runtime.operations.bundle_tools._run") as run,
            patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=StatusMismatch("wrong")),
        ):
            with self.assertRaisesRegex(RuntimeError, "previous now revoked"):
                self.apply()
            self.assertEqual(run.call_count, 2)
        self.assertEqual(guarded, ["test", "test", "previous"])
        self.assertEqual((self.root / "current").readlink(), Path("test"))

    def test_approved_rollback_checks_final_bundle_status(self):
        previous, verified = self.apply_fixture()
        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verified),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch(
                "serving_runtime.bridge_update.deployment_guard.verify_deployment_guard",
                return_value={"state": "verified"},
            ),
            patch("serving_runtime.operations.bundle_tools._run") as run,
            patch(
                "serving_runtime.operations.bundle_tools._checked_status", side_effect=[StatusMismatch("wrong"), None]
            ) as status,
        ):
            with self.assertRaisesRegex(RuntimeError, "이전 링크 복원 및 재시작 완료"):
                self.apply()
            self.assertEqual(run.call_count, 4)
            self.assertEqual(status.call_args.args[-1], "previous")
        self.assertEqual((self.root / "current").readlink(), Path("previous"))

    def test_lock_spans_serving_verification_and_rejects_stale_apply(self):
        _, verified = self.apply_fixture()
        verifying = threading.Event()
        resume = threading.Event()

        def status(*_args, **_kwargs):
            verifying.set()
            self.assertTrue(resume.wait(3))

        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verified),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard", return_value={"state": "verified"}),
            patch("serving_runtime.operations.bundle_tools._run") as run,
            patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=status),
            ThreadPoolExecutor(max_workers=1) as worker,
        ):
            first = worker.submit(self.apply, expected_current="previous")
            try:
                self.assertTrue(verifying.wait(3))
                with self.assertRaises(BundleStateChanged):
                    self.apply(expected_current="test")
            finally:
                resume.set()
            self.assertEqual(first.result(timeout=3)["bundle_id"], "test")
            with self.assertRaises(BundleStateChanged):
                self.apply(expected_current="previous")
            self.assertEqual(run.call_count, 2)
        self.assertEqual((self.root / "current").readlink(), Path("test"))

    def test_failed_old_rollout_cannot_restore_over_a_later_link(self):
        _, verified = self.apply_fixture()
        later = self.root / "newer-link"
        later.symlink_to("later")

        def replace_then_fail(*_args, **_kwargs):
            later.replace(self.root / "current")
            raise StatusMismatch("older rollout lost")

        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verified),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard", return_value={"state": "verified"}),
            patch("serving_runtime.operations.bundle_tools._run") as run,
            patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=replace_then_fail),
        ):
            with self.assertRaises(BundleStateChanged):
                self.apply()
            self.assertEqual(run.call_count, 2)
        self.assertEqual((self.root / "current").readlink(), Path("later"))
        self.assertFalse((self.root / "current.rollback").is_symlink())

    def test_evidence_artifact_bytes_and_engine_version_are_checked(self):
        artifact = self.root / "raw.txt"
        artifact.write_bytes(b"evidence")
        raw = self.evd.to_dict()
        raw["artifacts"] = [
            {
                "name": "raw",
                "path": "raw.txt",
                "sha256": hashlib.sha256(b"evidence").hexdigest(),
                "bytes": 8,
                "collected_at": NOW.isoformat(),
                "collector": "existing",
            }
        ]
        self.evd = Evidence.model_validate(raw).seal()
        self.res = self.res.model_copy(update={"evidence": self.evd.ref()}).seal()
        self.check["result_ref"] = self.res.ref().model_dump(mode="json")
        self.save()
        self.assertEqual(self.verify()["state"], "verified")
        artifact.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "artifact missing or changed"):
            self.verify()
        artifact.write_bytes(b"evidence")
        target = copy.deepcopy(self.target)
        target["engine"]["version"] = "other"
        raw_target = json.dumps(target).encode()
        target_file = replace(
            self.bundle.files[0],
            content=raw_target,
            sha256=hashlib.sha256(raw_target).hexdigest(),
            bytes=len(raw_target),
        )
        self.bundle = replace(self.bundle, files=(target_file, self.bundle.files[1]))
        self.guard["records"][0]["target_sha256"] = target_file.sha256
        self.save()
        with self.assertRaisesRegex(ValueError, "tested engine/model/version mismatch"):
            self.verify()

    def test_required_plan_must_be_applicable_and_have_the_measured_executor(self):
        original_plan = self.plan
        original_evd = self.evd
        for change in ({"executor": None}, {"applicability": "NOT_APPLICABLE"}, {"executor": "different-executor"}):
            raw = original_plan.to_dict()
            raw["items"][0].update(change)
            self.plan = Plan.model_validate(raw).seal()
            self.evd = original_evd.model_copy(update={"plan": self.plan.ref()}).seal()
            self.res = self.res.model_copy(update={"evidence": self.evd.ref()}).seal()
            self.check["result_ref"] = self.res.ref().model_dump(mode="json")
            self.save()
            with self.assertRaisesRegex(ValueError, "selected executable plan item missing"):
                self.verify()

    def test_apply_context_and_namespace_match_approved_target_before_mutation(self):
        previous, verified = self.apply_fixture()
        for context, namespace in (("other-context", "namespace"), ("context", "other-namespace")):
            with (
                patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verified),
                patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
                patch("serving_runtime.operations.bundle_tools._run") as run,
            ):
                with self.assertRaisesRegex(ValueError, "context/namespace"):
                    apply_bundle(
                        None,
                        str(self.root),
                        context,
                        namespace,
                        "http://127.0.0.1:9000",
                        None,
                        existing="test",
                        deployment_guard_path=str(self.path),
                    )
                run.assert_not_called()
            self.assertEqual((self.root / "current").readlink(), Path("previous"))

    def with_target(self, bundle, target):
        raw = json.dumps(target).encode()
        files = tuple(
            replace(item, content=raw, sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
            if item.role == "target" else item
            for item in bundle.files
        )
        return replace(bundle, target_ref=target["target_id"], files=files)

    def test_approved_bundle_must_match_the_installed_gateway_target_before_mutation(self):
        previous, verified = self.apply_fixture()
        self.assertEqual(self.verify()["state"], "verified")
        changes = (
            {"target_id": "other-engine"},
            {"kubernetes": {**self.target["kubernetes"], "selector": {"app": "other-engine"}}},
            {"kubernetes": {**self.target["kubernetes"], "container": "other-engine"}},
        )
        for changeset in changes:
            other = self.with_target(previous, {**self.target, **changeset})

            def verify(path):
                return other if Path(path).name == "previous" else verified(path)

            for dry_run in (True, False):
                with (
                    self.subTest(changes=changeset, dry_run=dry_run),
                    patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verify),
                    patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
                    patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard") as guard,
                    patch("serving_runtime.operations.bundle_tools._run") as run,
                ):
                    with self.assertRaisesRegex(ValueError, "현재 Gateway 대상"):
                        self.apply(dry_run=dry_run)
                    guard.assert_not_called()
                    run.assert_not_called()
                self.assertEqual((self.root / "current").readlink(), Path("previous"))

    def test_same_target_scope_allows_an_independently_verified_version(self):
        previous, verified = self.apply_fixture()
        old_target = {**self.target, "engine": {**self.target["engine"], "version": "0.30.0"}}
        old = self.with_target(previous, old_target)

        def verify(path):
            return old if Path(path).name == "previous" else verified(path)

        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verify),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard",
                  side_effect=lambda bundle, path: verify_deployment_guard(bundle, path, now=NOW)),
            patch("serving_runtime.operations.bundle_tools._run") as run,
        ):
            result = self.apply(dry_run=True)
            run.assert_not_called()
        self.assertEqual(result["deployment_guard"]["state"], "verified")
        self.assertEqual((self.root / "current").readlink(), Path("previous"))

    def test_automatic_rollback_refuses_a_changed_workload_even_with_approval(self):
        previous, verified = self.apply_fixture()
        changed = self.with_target(previous, {
            **self.target, "kubernetes": {**self.target["kubernetes"], "selector": {"app": "other-engine"}},
        })
        failed = False

        def verify(path):
            return changed if failed and Path(path).name == "previous" else verified(path)

        def fail_status(*args, **kwargs):
            nonlocal failed
            failed = True
            raise StatusMismatch("candidate did not start")

        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verify),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard",
                  return_value={"state": "verified"}) as guard,
            patch("serving_runtime.operations.bundle_tools._run") as run,
            patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=fail_status),
        ):
            with self.assertRaisesRegex(RuntimeError, "현재 Gateway 대상"):
                self.apply()
            self.assertEqual(run.call_count, 2)
            self.assertEqual([call.args[0].bundle_id for call in guard.call_args_list], ["test", "test"])
        self.assertEqual((self.root / "current").readlink(), Path("test"))

    def test_automatic_rollback_requires_original_bundle_sha_even_with_same_target(self):
        previous, verified = self.apply_fixture()
        replacement = replace(previous, sha256="8" * 64)
        failed = False

        def verify(path):
            return replacement if failed and Path(path).name == "previous" else verified(path)

        def fail_status(*args, **kwargs):
            nonlocal failed
            failed = True
            raise StatusMismatch("candidate failed")

        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verify),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions"),
            patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard",
                  return_value={"state": "verified"}),
            patch("serving_runtime.operations.bundle_tools._run") as run,
            patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=fail_status),
        ):
            with self.assertRaisesRegex(RuntimeError, "SHA-256이 적용 전 판본과 다릅니다"):
                self.apply()
            self.assertEqual(run.call_count, 2)
        self.assertEqual((self.root / "current").readlink(), Path("test"))

    def test_automatic_rollback_requires_readable_installed_permissions(self):
        _, verified = self.apply_fixture()

        def check_permissions(path, gid):
            self.assertEqual(gid, 10000)
            if path.name == "previous":
                raise ValueError("previous is not readable by the Gateway")

        with (
            patch("serving_runtime.operations.bundle_tools.verify_policy_bundle", side_effect=verified),
            patch("serving_runtime.operations.bundle_tools._check_deployed_permissions", side_effect=check_permissions),
            patch("serving_runtime.bridge_update.deployment_guard.verify_deployment_guard",
                  return_value={"state": "verified"}),
            patch("serving_runtime.operations.bundle_tools._run") as run,
            patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=StatusMismatch("candidate failed")),
        ):
            with self.assertRaisesRegex(RuntimeError, "previous is not readable by the Gateway"):
                self.apply()
            self.assertEqual(run.call_count, 2)
        self.assertEqual((self.root / "current").readlink(), Path("test"))

    def test_checked_status_requires_current_target_verification_for_guarded_apply(self):
        status = {
            "policy_bundle": {"bundle_id": "test"},
            "policy": {"approval": {"state": "verified"}, "gateway_active": True},
            "target": {
                "target_id": "engine",
                "registration": "ok",
                "gateway_hold": None,
                "verification": {"state": "ok"},
            },
            "backend": {"healthy": True},
        }

        def checked(document):
            with (
                patch(
                    "serving_runtime.operations.bundle_tools._port_forward",
                    return_value=nullcontext("http://127.0.0.1:9000"),
                ),
                patch("serving_runtime.operations.bundle_tools._status", return_value=document),
            ):
                _checked_status(
                    "context", "namespace", None, 9000, None, "test", timeout=0, expected_target_id="engine"
                )

        checked(status)
        wrong = copy.deepcopy(status)
        wrong["target"]["target_id"] = "another"
        with self.assertRaises(StatusMismatch):
            checked(wrong)
        unknown = copy.deepcopy(status)
        unknown["target"]["verification"]["state"] = "unavailable"
        with self.assertRaises(StatusUnavailable):
            checked(unknown)

    def test_canary_uses_inference_auth_and_checks_bounded_chat_response(self):
        class Response(io.BytesIO):
            status = 200
            headers = {"X-Request-ID": "request-123"}

        normal = json.dumps({"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}]}).encode()

        def serve(request, timeout):
            self.assertEqual(request.full_url, "http://127.0.0.1:9000/v1/chat/completions")
            self.assertEqual(request.get_header("Authorization"), "Bearer inference-secret")
            self.assertEqual(json.loads(request.data)["model"], "m")
            self.assertEqual(json.loads(request.data)["max_tokens"], 8)
            return Response(normal)

        with patch("serving_runtime.operations.bundle_tools.urlopen", side_effect=serve):
            result = _normal_canary("http://127.0.0.1:9000", "inference-secret", "m", 8)
        self.assertEqual(result["request_id"], "request-123")
        self.assertNotIn("inference-secret", json.dumps(result))
        for bad in (
            b"{}",
            b"x" * (1024 * 1024 + 1),
            json.dumps({"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]}).encode(),
        ):
            with patch("serving_runtime.operations.bundle_tools.urlopen", return_value=Response(bad)):
                with self.assertRaises(StatusMismatch):
                    _normal_canary("http://127.0.0.1:9000", None, "m", 8)

    def test_checked_status_matches_exact_bundle_before_sending_canary(self):
        document = {
            "policy_bundle": {"bundle_id": "test", "sha256": "b" * 64},
            "policy": {"approval": {"state": "verified"}, "gateway_active": True},
            "target": {
                "target_id": "engine",
                "registration": "ok",
                "gateway_hold": None,
                "verification": {"state": "ok"},
            },
            "backend": {"healthy": True},
        }
        with (
            patch(
                "serving_runtime.operations.bundle_tools._port_forward",
                return_value=nullcontext("http://127.0.0.1:9000"),
            ),
            patch("serving_runtime.operations.bundle_tools._status", return_value=document),
            patch(
                "serving_runtime.operations.bundle_tools._normal_canary", return_value={"state": "verified"}
            ) as canary,
        ):
            result = _checked_status(
                "context",
                "namespace",
                None,
                9000,
                None,
                "test",
                timeout=0,
                expected_target_id="engine",
                expected_bundle_sha256="b" * 64,
                canary_model="m",
            )
            self.assertEqual(result["canary"]["state"], "verified")
            self.assertEqual(canary.call_count, 1)
            document["policy_bundle"]["sha256"] = "wrong"
            with self.assertRaises(StatusMismatch):
                _checked_status(
                    "context",
                    "namespace",
                    None,
                    9000,
                    None,
                    "test",
                    timeout=0,
                    expected_target_id="engine",
                    expected_bundle_sha256="b" * 64,
                    canary_model="m",
                )
            self.assertEqual(canary.call_count, 1)


class NormalCanaryGatewayTest(unittest.TestCase):
    def test_canary_runs_through_real_gateway_and_mock_engine_http(self):
        from serving_runtime.gateway.app import GatewayApp
        from serving_runtime.config.config import MVPConfig
        from serving_runtime.devtools.mock_engine import MockEngine
        from serving_runtime.policy.policy import load_policy

        root = Path(__file__).resolve().parents[1]
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        data = Path(temporary.name)
        try:
            engine = MockEngine(port=0, receipts_path=data / "engine_receipts.jsonl").start()
        except PermissionError as error:
            self.skipTest(f"local sockets unavailable: {error}")
        self.addCleanup(engine.stop)
        policy = root / "examples/mvp/policy.json"
        config = MVPConfig(
            gateway_port=0, engine_port=0, policy_path=str(policy), data_dir=str(data), relay_timeout_s=2
        )
        gateway = GatewayApp(config, load_policy(policy), engine.address).start()
        self.addCleanup(gateway.stop)
        host, port = gateway.address
        result = _normal_canary(f"http://{host}:{port}", None, "test-model", 8)
        self.assertEqual(result["state"], "verified")
        self.assertEqual(result["model"], "test-model")
        self.assertTrue(result["request_id"])
        self.assertEqual(len(result["response_sha256"]), 64)
