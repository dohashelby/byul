"""E1 policy profile selection and per-target bundle build."""

from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import tempfile
import unittest

from serving_runtime.cli import main
from serving_runtime.operations.bundle_tools import _canonical, _sha, build_bundle
from serving_runtime.operations.target_policy_selection import prepare_target_policies


RUNTIME = Path(__file__).resolve().parents[1]
GATEWAY_RULES = {
    "allowed_models": ["test-model"],
    "output_default_tokens": 8,
    "output_max_tokens": 64,
    "max_body_bytes": 32768,
}


class TargetPolicySelectionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.selection_path = self.root / "selection-source.json"
        self.selection = {
            "schema_version": "runtime-target-policy-selection/1.0",
            "common": "normal",
            "profiles": {
                "normal": GATEWAY_RULES,
                "more-restrictive": {**GATEWAY_RULES, "output_max_tokens": 16},
            },
            "targets": [self.target(engine) for engine in ("vllm", "sglang")],
        }

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value))
        return path

    def target(self, engine):
        server = json.loads((RUNTIME / f"tests/fixtures/bundle-server-{engine}.json").read_text())
        target = server["target"]
        target["target_id"] = engine + "-target"
        target["kubernetes"]["namespace"] = engine + "-lab"
        target["engine"]["version"] = "0.34.0" if engine == "vllm" else "0.5.23"
        self.write(f"{engine}-server.json", server)
        env = json.loads((RUNTIME.parent / "contracts/examples/environment.json").read_text())
        env["environment_id"] = engine + "-env"
        env["target"]["target_ref"] = target["target_id"]
        env["target"]["engine"].update(name=engine, runtime_kind=engine, version=target["engine"]["version"],
                                      image_digest=target["engine"]["image_digest"])
        env["deployment"].update(namespace=target["kubernetes"]["namespace"],
                                 kubernetes_context=target["kubernetes"]["context"],
                                 engine_container=target["kubernetes"]["container"],
                                 gateway_schema_version=server["gateway_schema_version"])
        variant = "gpu-lab" if engine == "vllm" else "gpu-lab-sglang"
        intent_doc = json.loads((RUNTIME / f"lab/{variant}/intent.aws-lab.json").read_text()
                                .replace("REPLACE_IMAGE_DIGEST_HEX", "a" * 64).replace("REPLACE_PROFILE", "test"))
        intent_doc["namespace"] = target["kubernetes"]["namespace"]
        self.write(f"{engine}-intent.json", intent_doc)
        env_path = self.write(f"{engine}-environment.json", env)
        env_digest = _sha(_canonical(env))
        draft = {
            "schema_version": "byul-policy/0.1", "policy_id": engine + "-policy", "policy_version": "1",
            "created_at": "2026-11-25T00:00:00Z", "data_origin": "EXAMPLE", "status": "DRAFT",
            "target_ref": target["target_id"],
            "environment_ref": {"id": env["environment_id"], "revision": 1, "sha256": env_digest},
            "validity": {"valid_from": "2026-11-25T00:00:00Z", "valid_until": "2099-12-10T00:00:00Z"},
            "approval": None,
            "verification": {"pack": {"id": "PACK-TEST", "revision": 1}, "values": {},
                             "scope": {"include": [], "exclude": []}, "exceptions": []},
            "runtime": {"gateway": {**GATEWAY_RULES, "max_body_bytes": 65536},
                        "enforcement": {"intent_schema": intent_doc["schema"], "intent": intent_doc},
                        "exec_exceptions": []},
        }
        draft_path = self.write(f"{engine}-draft.json", draft)
        return {"target_ref": target["target_id"], "environment": {"path": env_path.name, "sha256": env_digest},
                "draft": {"path": draft_path.name, "sha256": _sha(_canonical(draft))}}

    def select(self, result, include_override):
        source = deepcopy(self.selection)
        if include_override:
            source["targets"][1]["profile"] = "more-restrictive"
        self.selection_path.write_text(json.dumps(source))
        captured = io.StringIO()
        with redirect_stdout(captured):
            code = main(["bundle", "prepare-targets", "--selection", str(self.selection_path), "--output", str(result)])
        self.assertEqual(code, 0)
        index = json.loads(captured.getvalue())
        self.assertEqual(index, json.loads((result / "selection.json").read_text()))
        return index

    def build(self, path, policy, engine, bundle_id, confirmed=False):
        if confirmed:
            # The authoring command never supplies these independent approval inputs.
            policy = {**policy, "status": "CONFIRMED", "approval": {
                "approved_by": f"test-reviewer-{engine}", "approved_at": "2026-11-25T01:00:00Z",
                "approval_ref": f"fixture-{engine}-approval",
            }}
            path = self.write(f"{bundle_id}-confirmed.json", policy)
        return build_bundle(str(path), _sha(_canonical(policy)), str(self.root / f"{engine}-server.json"),
                            str(self.root / f"{engine}-intent.json"), str(self.root / "bundles"), bundle_id)

    def test_common_and_distinct_profiles_yield_independent_target_bundles(self):
        for override in (False, True):
            with self.subTest(override=override):
                output = self.root / f"prepared-{override}"
                index = self.select(output, override)
                self.assertEqual([entry["engine"] for entry in index["targets"]], ["vllm", "sglang"])
                self.assertEqual([entry["profile"] for entry in index["targets"]],
                                 ["normal", "more-restrictive" if override else "normal"])
                for entry, assignment in zip(index["targets"], self.selection["targets"], strict=True):
                    engine = entry["engine"]
                    policy_path = output / entry["draft_path"]
                    policy = json.loads(policy_path.read_text())
                    source = json.loads((self.root / assignment["draft"]["path"]).read_text())
                    self.assertEqual(policy["status"], "DRAFT")
                    self.assertIsNone(policy["approval"])
                    self.assertEqual(policy["runtime"]["enforcement"], source["runtime"]["enforcement"])
                    self.assertEqual(policy["environment_ref"], source["environment_ref"])
                    self.assertEqual(_sha(_canonical(policy)), entry["draft_sha256"])
                    with self.assertRaisesRegex(ValueError, "CONFIRMED"):
                        self.build(policy_path, policy, engine, f"{engine}-{override}")
                    bundle = self.build(policy_path, policy, engine, f"{engine}-{override}", confirmed=True)
                    self.assertEqual(bundle.target_ref, f"{engine}-target")
                    gateway = load_gateway(bundle)
                    self.assertEqual(gateway["approval_ref"], f"fixture-{engine}-approval")
                    self.assertEqual(gateway["output_max_tokens"],
                                     16 if override and engine == "sglang" else 64)
                    other = "sglang" if engine == "vllm" else "vllm"
                    with self.assertRaisesRegex(ValueError, "target_id"):
                        self.build(policy_path, policy, other, f"{engine}-{override}-wrong", confirmed=True)

    def test_inherit_limits_from_common_and_source_through_cli(self):
        self.selection["profiles"]["normal"] = {**GATEWAY_RULES, "allowed_models": ["test-model", "other"],
                                                "output_max_tokens": 128}
        self.selection["targets"][0]["limits"] = {}
        self.selection["targets"][1]["limits"] = {"output_max_tokens": 16, "max_body_bytes": 8192}
        out = self.root / "inherited"
        index = self.select(out, False)
        for i, item in enumerate(index["targets"]):
            path = out / item["draft_path"]
            policy = json.loads(path.read_text())
            rules = policy["runtime"]["gateway"]
            self.assertEqual(rules["output_max_tokens"], [64, 16][i])
            self.assertEqual(rules["max_body_bytes"], [32768, 8192][i])
            self.assertEqual(rules["allowed_models"], ["test-model"])
            self.assertEqual(item["profile_sha256"], _sha(_canonical(rules)))
            self.assertIsNone(policy["approval"])
            bundle = self.build(path, policy, item["engine"], "inherited-" + str(i), True)
            self.assertEqual(load_gateway(bundle)["output_max_tokens"], [64, 16][i])

    def configure_13(self, fields):
        self.selection["profiles"]["normal"] = {**GATEWAY_RULES, **fields}
        for i, target in enumerate(self.selection["targets"]):
            engine = target["target_ref"].split("-")[0]
            server_path = self.root / f"{engine}-server.json"
            server = json.loads(server_path.read_text())
            self.write(server_path.name, {**server, "gateway_schema_version": "runtime-mvp/1.3"})
            env_path = self.root / target["environment"]["path"]
            env = json.loads(env_path.read_text())
            env["deployment"]["gateway_schema_version"] = "runtime-mvp/1.3"
            self.write(env_path.name, env)
            target["environment"]["sha256"] = _sha(_canonical(env))
            draft_path = self.root / target["draft"]["path"]
            draft = json.loads(draft_path.read_text())
            draft["environment_ref"]["sha256"] = target["environment"]["sha256"]
            draft["runtime"]["gateway"] = {**GATEWAY_RULES, **fields}
            self.write(draft_path.name, draft)
            target["draft"]["sha256"] = _sha(_canonical(draft))
            target["limits"] = {"output_max_tokens": 16} if i else {}

    def test_13_cli_preserves_fields_on_both_engines(self):
        sample = json.loads((RUNTIME / "examples/demo-20261129/policy.agent.json").read_text())
        for i, fields in enumerate((
            {"profile": "agent", "field_opening": sample["field_opening"]},
            {"field_opening": {"multimodal": {"enabled": True, "max_images": 2}}},
        )):
            self.configure_13(fields)
            out = self.root / f"inherit13-{i}"
            for j, item in enumerate(self.select(out, False)["targets"]):
                path = out / item["draft_path"]
                policy = json.loads(path.read_text())
                bundle = self.build(path, policy, item["engine"], f"bundle13-{i}-{j}", True)
                bundle.require_product_gateway_profile()
                gateway = load_gateway(bundle)
                self.assertEqual(gateway["schema_version"], "runtime-mvp/1.3")
                self.assertEqual(gateway["field_opening"], fields["field_opening"])
                self.assertEqual(gateway["output_max_tokens"], (64, 16)[j])

    def test_13_rejects_relaxed_limits_and_nested_switches(self):
        self.configure_13({"field_opening": {"multimodal": {"enabled": True, "max_images": 2}}})
        for key, value in (("output_max_tokens", 128),
                           ("field_opening", {"multimodal": {"enabled": True, "max_images": 3}})):
            selection = deepcopy(self.selection)
            selection["profiles"]["normal"][key] = value
            for target in selection["targets"]:
                target.pop("limits")
            with self.assertRaises(ValueError):
                prepare_target_policies(self.write("expanded.json", selection), self.root / "expanded")
            self.assertFalse((self.root / "expanded").exists())

    def test_13_does_not_drop_or_expand_openings(self):
        for profile in ({"profile": "zeroday-lab"}, {"field_opening": {"multimodal": {"enabled": "yes"}}},
                        {"field_opening": {"multimodal": {"enabled": True, "max_images": 2}}}):
            self.configure_13(profile)
            for inherited in (True, False):
                selection = deepcopy(self.selection)
                if not inherited:
                    for target in selection["targets"]:
                        target.pop("limits")
                if profile.get("field_opening", {}).get("multimodal", {}).get("enabled") is True:
                    selection["profiles"]["normal"].pop("field_opening")
                with self.assertRaises(ValueError):
                    prepare_target_policies(self.write("invalid.json", selection), self.root / "bad13")
                self.assertFalse((self.root / "bad13").exists())

    def test_invalid_second_target_leaves_no_partial_selection(self):
        for limits in ({"output_max_tokens": 65}, {"max_body_bytes": 32769}, {"max_context_tokens": None},
                       {"allowed_models": ["other"]}, {"max_n": 2}, {"output_max_tokens": True},
                       {"output_max_tokens": 4}, {"profile": "agent"}):
            with self.subTest(limits=limits):
                self.selection["targets"][1]["limits"] = limits
                source = self.write("selection-source.json", self.selection)
                out = self.root / "refused"
                with self.assertRaises(ValueError):
                    prepare_target_policies(source, out)
                self.assertFalse(out.exists())

    def test_refuses_swapped_target_or_approval_or_expanded_model_list_without_output(self):
        for issue in ("target", "approval", "intent-scope", "profile", "model", "invalid-rule"):
            with self.subTest(issue=issue):
                selection = deepcopy(self.selection)
                if issue == "target":
                    selection["targets"][1]["environment"] = selection["targets"][0]["environment"]
                elif issue in {"approval", "intent-scope"}:
                    path = self.root / selection["targets"][1]["draft"]["path"]
                    document = json.loads(path.read_text())
                    if issue == "approval":
                        document["approval"] = {"approval_ref": "cannot-copy"}
                    else:
                        document["runtime"]["enforcement"]["intent"]["namespace"] = "vllm-lab"
                    self.write("rejected-draft.json", document)
                    selection["targets"][1]["draft"] = {
                        "path": "rejected-draft.json", "sha256": _sha(_canonical(document)),
                    }
                elif issue == "profile":
                    selection["targets"][1]["profile"] = "unknown"
                elif issue == "model":
                    selection["profiles"]["normal"]["allowed_models"] = ["test-model", "additional"]
                else:
                    selection["targets"][1]["profile"] = "more-restrictive"
                    selection["profiles"]["more-restrictive"]["output_max_tokens"] = 1
                self.selection_path.write_text(json.dumps(selection))
                output = self.root / issue
                with self.assertRaises(ValueError):
                    prepare_target_policies(self.selection_path, output)
                self.assertFalse(output.exists())


def load_gateway(bundle):
    return json.loads(next(item.content for item in bundle.files if item.role == "gateway_policy"))
