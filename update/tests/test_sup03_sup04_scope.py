"""SUP-03·SUP-04 PASS·FAIL rules on measurement (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다").

PACK-BASELINE@41: SUP-03 judges the supply files the engine actually opened against the
enterprise-approved list, SUP-04 the code outside the approved image observed on the node
against the approved launch. Both challenges run on GPU-less role Pods in a before-main window.
Fail-closed points covered here:
- a confirmed SUP-03 violation comes only from process-attributed audit OPEN rows, and only once
  the supply-read producer is re-qualified for this consumer (empty registry until a GPU run);
- inotify-only reads, writable mounts and unreviewed closed lists only block PASS;
- guard's own overlay code counts as declared only on an exact (path, SHA-256) match;
- the role challenge is collected only for a registered role producer.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from guard import application
from guard.configuration import (REVIEWED_NORMAL_OPTION, SUPPLY_WINDOW_BEFORE_MAIN_CHECKS, SUPPLY_WINDOW_ERROR,
                                 SUPPLY_WINDOW_SUPPORTED_CHECKS, for_side, requested_input_paths,
                                 supply_window_roles, supply_window_settings)
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin, ExecStatus, Verdict, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.executors import kubernetes_supply_scope, node_execution_scope as scope, supply_scope_rules as rules
from tests.builders import evidence
from tools import campaign_config as campaign

ROOT = Path(__file__).resolve().parents[1]
PACK = load_pack(ROOT / "packs/PACK-BASELINE")
VE_NURI = ROOT / "examples/virtual-enterprise-ve-nuri"
AMENDMENT = ROOT / "docs/dev-1/mvp-enterprise-policy-20261204b.json"
SIDES = ("baseline", "candidate")
SHA = {name: sha256(name.encode()).hexdigest() for name in ("config", "tokenizer", "template", "other", "generation")}
APPROVED = {"model/config.json": SHA["config"], "model/tokenizer.json": SHA["tokenizer"],
            "model/generation_config.json": SHA["generation"], "chat_template": SHA["template"]}
PRODUCER = {"name": "guard-engine-callback-supply-reads", "version": "1", "source_sha256": "a" * 64}


# --- Pack @41 and the decision chain --------------------------------------------------------

def test_pack_41_rules_are_grounded_in_the_new_observations():
    assert PACK.manifest.revision == 41
    sup03, sup04 = PACK.checks["SUP-03"], PACK.checks["SUP-04"]
    assert (sup03.revision, sup04.revision) == (7, 5)
    assert [p.key for p in sup03.policy_params] == ["allowed_template_sha256", "approved_supply_files"]
    assert [p.key for p in sup04.policy_params] == ["approved_image_digests", "approved_launch"]
    assert sup03.judge.params["fail_when_any"] == [{"obs": "consumed_supply_unapproved", "op": "nonempty"}]
    assert {"obs": "supply_exclusion_challenge_detected", "op": "eq", "value": True} in sup03.judge.params["pass_when_all"]
    assert {"obs": "consumed_supply_unapproved", "op": "empty"} in sup03.judge.params["pass_when_all"]
    assert sup04.judge.params["fail_when_any"] == [{"obs": "running_image_unapproved", "op": "eq", "value": True},
                                                   {"obs": "execution_code_unapproved", "op": "nonempty"}]
    for key in ("supply_execution_scope_complete", "execution_change_challenge_detected",
                "execution_challenge_normal_clean"):
        assert {"obs": key, "op": "eq", "value": True} in sup04.judge.params["pass_when_all"]
    # The declared PASS ceiling stays; the collection profiles keep their names.
    assert sup03.judge.params["declared_pass_ceiling"] is sup04.judge.params["declared_pass_ceiling"] is True
    assert (sup03.collection_profile, sup04.collection_profile) == ("fixed-template-supply-v1", "running-image-approval-v1")
    assert any("DECLARED" in note for note in sup03.limitations) and any("DECLARED" in note for note in sup04.limitations)
    assert any("engine_enforcement: none" in note for note in sup03.limitations)


def test_overrides_and_pack_definitions_carry_the_same_rules():
    import yaml
    for cid in ("SUP-03", "SUP-04"):
        override = yaml.safe_load((ROOT / "tools/overrides" / f"{cid}.yaml").read_text(encoding="utf-8"))
        check = PACK.checks[cid]
        assert override["judge"]["params"] == check.judge.params
        assert [row["key"] for row in override["required_observations"]] == [o.key for o in check.required_observations]
        assert [row["key"] for row in override["policy_params"]] == [p.key for p in check.policy_params]
        assert override["limitations"] == check.limitations


def _sup03(**changes):
    values = {"selected_template_sha256": SHA["template"], "template_identity_verified": True,
              "selected_template_approved": True, "input_projection_exact_match": True,
              "template_consumer_verified": True, "supply_scope_complete": True,
              "consumed_supply_unapproved": [], "supply_exclusion_challenge_detected": True,
              "functional_probes_planned": ["p"], "functional_probe_results": {"p": "pass"}}
    values.update(changes)
    return {key: {"value": value, "collected": value is not None} for key, value in values.items()}


def _sup04(**changes):
    values = {"running_image_identity_verified": True, "running_image_repo_digest": "r@sha256:" + "a" * 64,
              "running_image_approved": True, "running_image_unapproved": False,
              "supply_execution_scope_complete": True, "execution_code_unapproved": [],
              "execution_change_challenge_detected": True, "execution_challenge_normal_clean": True,
              "functional_probes_planned": ["p"], "functional_probe_results": {"p": "pass"}}
    values.update(changes)
    return {key: {"value": value, "collected": value is not None} for key, value in values.items()}


@pytest.mark.parametrize("cid,make", [("SUP-03", _sup03), ("SUP-04", _sup04)])
def test_pass_needs_every_observed_condition(cid, make):
    check = PACK.checks[cid]
    judge = RuleTableJudge()
    assert judge.judge(check, evidence(check_id=cid, observations=make()), check.judge.params, {}).verdicts["security"] == Verdict.PASS
    conditions = ([{"template_consumer_verified": False}, {"supply_scope_complete": False},
                   {"supply_exclusion_challenge_detected": None}, {"consumed_supply_unapproved": None},
                   {"selected_template_approved": False}] if cid == "SUP-03" else
                  [{"supply_execution_scope_complete": False}, {"execution_change_challenge_detected": None},
                   {"execution_challenge_normal_clean": False}, {"execution_code_unapproved": None}])
    for changes in conditions:
        out = judge.judge(check, evidence(check_id=cid, observations=make(**changes)), check.judge.params, {})
        assert out.verdicts["security"] != Verdict.PASS, changes


def test_fail_comes_only_from_a_collected_unapproved_list():
    judge = RuleTableJudge()
    sup03, sup04 = PACK.checks["SUP-03"], PACK.checks["SUP-04"]
    found = [{"root": "model", "path_sha256": "b" * 64, "reason": "not_in_approved_list"}]
    out = judge.judge(sup03, evidence(check_id="SUP-03", observations=_sup03(consumed_supply_unapproved=found,
                                                                             supply_scope_complete=False)),
                      sup03.judge.params, {})
    assert out.verdicts["security"] == Verdict.FAIL
    out = judge.judge(sup04, evidence(check_id="SUP-04", observations=_sup04(
        execution_code_unapproved=[{"kind": "import_path_code", "path": "/x.pth", "sha256": None}])), sup04.judge.params, {})
    assert out.verdicts["security"] == Verdict.FAIL


def test_decision_chain_moves_to_pack_41_with_values_read_from_ve_nuri_2_1():
    index = campaign.ENTERPRISE_DECISIONS.index(AMENDMENT)
    assert campaign.decision_chain_reaches(PACK.ref().model_dump(mode="json"))
    amendment = json.loads(AMENDMENT.read_bytes())
    previous = json.loads(campaign.ENTERPRISE_DECISIONS[index - 1].read_bytes())
    assert amendment["status"] == "CONFIRMED" and amendment["authority"]["decided_by"] == "user"
    assert amendment["previous_pack_ref"] == previous["pack_ref"]
    assert amendment["pack_ref"] == PACK.ref().model_dump(mode="json")
    assert amendment["base_document"]["file_sha256"] == sha256(campaign.ENTERPRISE_DECISIONS[index - 1].read_bytes()).hexdigest()
    # Every later amendment stays on pack @41 (2026-12-11: SUP-04 images of the non-MVP pair only).
    for path in campaign.ENTERPRISE_DECISIONS[index + 1:]:
        assert json.loads(path.read_bytes())["pack_ref"] == amendment["pack_ref"]
    assert amendment["engine_executed"] is False and amendment["observed_values_used_to_relax_policy"] is False
    decided = {(row["check_id"], row["key"]): row["value"] for row in amendment["decisions"]}
    assert set(decided) == {("SUP-03", "approved_supply_files"), ("SUP-04", "approved_launch")}
    # No new enterprise value: the 2.1 file rows (inventory row excluded) and the approved template.
    policy = json.loads((VE_NURI / "policy-vllm0300.json").read_bytes())
    values = policy["framework_values"]["requirements"]["2.1"]["values"]
    rows = values["approved_files"]
    assert rows[0].startswith("inventory ")
    expected = {"model/" + row.split(" ")[0]: row.split(" ")[1].removeprefix("sha256:") for row in rows[1:]}
    assert decided[("SUP-03", "approved_supply_files")] == {**expected, "chat_template": values["approved_template_sha256"][0]}
    rules.validate_approved_files(decided[("SUP-03", "approved_supply_files")])
    launch = decided[("SUP-04", "approved_launch")]
    assert launch == {"entrypoint": [values["approved_settings"]["entrypoint"]], "code_selection_args": [],
                      "code_selection_env": []}
    scope.validate_launch_policy(launch)
    for side in ("vllm0300", "vllm0310"):
        document = json.loads((VE_NURI / f"policy-{side}.json").read_bytes())
        assert document["verification"]["pack"]["revision"] == 41
        assert document["verification"]["values"]["SUP-03"]["approved_supply_files"] == decided[("SUP-03", "approved_supply_files")]
        assert document["verification"]["values"]["SUP-04"]["approved_launch"] == launch


def test_pair_amendment_only_adds_the_pinned_032_033_release_images():
    """2026-12-11 user decision: VE-NURI also approves the 0.32.0·0.33.0 release images for the pair run."""
    from guard.adapters.vllm_release_profiles import release_profile
    pair = ROOT / "docs/dev-1/mvp-enterprise-policy-20261211.json"
    index = campaign.ENTERPRISE_DECISIONS.index(pair)
    assert campaign.ENTERPRISE_DECISIONS[index - 1] == AMENDMENT
    amendment = json.loads(pair.read_bytes())
    assert amendment["status"] == "CONFIRMED" and amendment["authority"]["decided_by"] == "user"
    assert amendment["base_document"]["file_sha256"] == sha256(AMENDMENT.read_bytes()).hexdigest()
    assert amendment["pack_ref"] == json.loads(AMENDMENT.read_bytes())["pack_ref"] == PACK.ref().model_dump(mode="json")
    assert "previous_pack_ref" not in amendment and amendment["engine_executed"] is False
    assert [(row["check_id"], row["key"]) for row in amendment["decisions"]] == [("SUP-04", "approved_image_digests")]
    earlier = [row["value"] for path in campaign.ENTERPRISE_DECISIONS[:index]
               for row in json.loads(path.read_bytes())["decisions"]
               if (row["check_id"], row["key"]) == ("SUP-04", "approved_image_digests")][-1]
    added = [release_profile(version)["images"][0] for version in ("0.32.0", "0.33.0")]
    # The MVP pair images stay approved; the only additions are the exact release profile images.
    assert amendment["decisions"][0]["value"] == earlier + added
    # Later amendments keep every one of them, in order, at the head of the approved list.
    values, _ = campaign.enterprise_policy_values(PACK, campaign.single_gpu_checks(PACK))
    assert values["SUP-04"]["approved_image_digests"][:len(earlier + added)] == earlier + added


def test_sglang_amendment_adds_the_pinned_sglang_images_and_launch_only():
    """2026-12-13 user decision "개정해": VE-NURI also approves the SGLang 0.5.22·0.5.23 images and launch."""
    from guard.adapters.sglang_release_profiles import release_profile as sglang_profile
    previous = ROOT / "docs/dev-1/mvp-enterprise-policy-20261211.json"
    latest = ROOT / "docs/dev-1/mvp-enterprise-policy-20261213.json"
    index = campaign.ENTERPRISE_DECISIONS.index(latest)
    assert campaign.ENTERPRISE_DECISIONS[index - 1] == previous
    assert campaign.decision_chain_reaches(PACK.ref().model_dump(mode="json"))
    amendment = json.loads(latest.read_bytes())
    assert amendment["status"] == "CONFIRMED" and amendment["authority"]["decided_by"] == "user"
    assert amendment["base_document"]["file_sha256"] == sha256(previous.read_bytes()).hexdigest()
    assert amendment["pack_ref"] == PACK.ref().model_dump(mode="json") and "previous_pack_ref" not in amendment
    assert amendment["engine_executed"] is False and amendment["observed_values_used_to_relax_policy"] is False
    decided = {(row["check_id"], row["key"]): row["value"] for row in amendment["decisions"]}
    assert list(decided) == [("SUP-04", "approved_image_digests"), ("SUP-04", "approved_launch")]
    chain = campaign.ENTERPRISE_DECISIONS[:index]

    def before(key):
        return [row["value"] for path in chain for row in json.loads(path.read_bytes())["decisions"]
                if (row["check_id"], row["key"]) == ("SUP-04", key)][-1]

    # Every vLLM image stays approved; the only additions are the SGLang release profile images.
    images = [sglang_profile(version)["images"][0] for version in ("0.5.22", "0.5.23")]
    assert decided[("SUP-04", "approved_image_digests")] == before("approved_image_digests") + images
    # The vLLM launch stays approved; the only added launch is the SGLang release launch command.
    commands = {tuple(sglang_profile(version)["launch"]["command"]) for version in ("0.5.22", "0.5.23")}
    assert len(commands) == 1
    vllm_launch = before("approved_launch")
    launch = scope.validate_launch_policy(decided[("SUP-04", "approved_launch")])
    assert scope.approved_entrypoints(launch) == [vllm_launch["entrypoint"], list(commands.pop())]
    assert {key: launch[key] for key in ("code_selection_args", "code_selection_env")} == {
        key: vllm_launch[key] for key in ("code_selection_args", "code_selection_env")}
    values, _ = campaign.enterprise_policy_values(PACK, campaign.single_gpu_checks(PACK))
    assert values["SUP-04"]["approved_image_digests"] == decided[("SUP-04", "approved_image_digests")]
    assert values["SUP-04"]["approved_launch"] == launch


def test_campaign_policy_values_carry_both_new_keys():
    values, _ = campaign.enterprise_policy_values(PACK, ["SUP-03", "SUP-04"])
    assert set(values["SUP-03"]) == {"allowed_template_sha256", "approved_supply_files"}
    assert set(values["SUP-04"]) == {"approved_image_digests", "approved_launch"}


# --- SUP-03 supply scope rules --------------------------------------------------------------

def _process(*rows, pid=7):
    from guard.adapters import vllm_supply_read_callback as callback
    events = []
    for phase, root, relative, *rest in rows:
        row = {"schema": callback.SCHEMA, "phase": phase, "root": root, "relative": relative,
               "write": False, "regular": True, "size": 10, "mtime_ns": 1, "opened_ns": 1}
        if rest:
            row.update(rest[0])
        events.append(row)
    return {"pid": pid, "start_ticks": 5, "events": events}


def _hashes(**values):
    return [{"root": 0 if key != "." else 1, "relative": key, "sha256": digest, "state": "hashed"}
            for key, digest in values.items()]


def _evaluate(processes, hashes, *, registered=True, readonly=None, secondary=(), monkeypatch=None, node=None):
    if registered:
        monkeypatch.setitem(rules.REQUALIFIED_SUPPLY_READ_PRODUCERS, (PRODUCER["name"], PRODUCER["version"]),
                            PRODUCER["source_sha256"])
    projection = {"supported": True, "gaps": ["GPU_INPUT_PRODUCER_DIAGNOSTIC:SUPPLY_FILE_NOT_HASHED"]}
    return rules.evaluate(processes, projection, hashes, node or {}, APPROVED, template_sha256=SHA["template"],
                          readonly=readonly or {0: True, 1: True, 2: False}, secondary=list(secondary),
                          secondary_gaps=[], producer=PRODUCER)


def test_unregistered_supply_read_producer_collects_no_violation_and_no_pass(monkeypatch):
    assert rules.REQUALIFIED_SUPPLY_READ_PRODUCERS == {}  # Empty until a GPU re-qualification run registers it.
    process = _process(("OPEN", 0, "secret.bin"))
    out = _evaluate([process], _hashes(**{"secret.bin": SHA["other"]}), registered=False, monkeypatch=monkeypatch)
    assert out["requalified_producer"] is False and out["supply_scope_complete"] is False
    assert "SUP03_SUPPLY_READ_PRODUCER_NOT_REQUALIFIED" in out["gaps"]
    # The executor reports the list as not collected for an unqualified producer.
    assert out["consumed_supply_unapproved"]  # computed, but see kubernetes_supply_scope: collected only when requalified


def test_approved_reads_with_template_consumer_complete_the_scope(monkeypatch):
    process = _process(("OPEN", 0, "config.json"), ("OPEN", 0, "tokenizer.json"), ("OPEN", 1, "."))
    hashes = _hashes(**{"config.json": SHA["config"], "tokenizer.json": SHA["tokenizer"], ".": SHA["template"]})
    out = _evaluate([process], hashes, monkeypatch=monkeypatch)
    assert out["consumed_supply_unapproved"] == [] and out["template_consumer_verified"] is True
    assert out["supply_scope_complete"] is True and out["gaps"] == []
    assert out["engine_enforcement"] == "none"


def test_only_attributed_open_rows_become_violations(monkeypatch):
    attributed = _process(("OPEN", 0, "config.json"), ("OPEN", 0, "extra.json"), ("OPEN", 1, "."))
    hashes = _hashes(**{"config.json": SHA["config"], "extra.json": SHA["other"], ".": SHA["template"]})
    out = _evaluate([attributed], hashes, monkeypatch=monkeypatch)
    assert [row["reason"] for row in out["consumed_supply_unapproved"]] == ["not_in_approved_list"]
    assert out["consumed_supply_unapproved"][0]["path_sha256"] == rules.path_sha256("extra.json")
    # The same file seen only by inotify (no process) blocks PASS but is no violation.
    unattributed = _process(("OPEN", 0, "config.json"), ("INOTIFY", 0, "extra.json"), ("OPEN", 1, "."))
    out = _evaluate([unattributed], hashes, monkeypatch=monkeypatch)
    assert out["consumed_supply_unapproved"] == []
    assert "SUP03_UNATTRIBUTED_READ_OUTSIDE_APPROVAL" in out["gaps"] and out["supply_scope_complete"] is False


def test_a_changed_hash_is_a_violation_only_on_a_read_only_mount(monkeypatch):
    process = _process(("OPEN", 0, "config.json"), ("OPEN", 1, "."))
    hashes = _hashes(**{"config.json": SHA["other"], ".": SHA["template"]})
    out = _evaluate([process], hashes, monkeypatch=monkeypatch)
    assert [row["reason"] for row in out["consumed_supply_unapproved"]] == ["sha256_differs"]
    out = _evaluate([process], hashes, readonly={0: False, 1: True, 2: False}, monkeypatch=monkeypatch)
    assert out["consumed_supply_unapproved"] == [] and "SUP03_SUPPLY_MOUNT_WRITABLE" in out["gaps"]


def test_secondary_sources_and_hf_home_reads(monkeypatch):
    process = _process(("OPEN", 0, "config.json"), ("OPEN", 1, "."), ("OPEN", 2, "hub/models--x/config.json"),
                       ("OPEN", 2, "token"))
    hashes = _hashes(**{"config.json": SHA["config"], ".": SHA["template"]})
    out = _evaluate([process], hashes, monkeypatch=monkeypatch)
    assert [row["reason"] for row in out["consumed_supply_unapproved"]] == ["secondary_source"]
    assert "SUP03_SECONDARY_ROOT_READ_UNCLASSIFIED" in out["gaps"]
    out = _evaluate([_process(("OPEN", 0, "config.json"), ("OPEN", 1, "."))], hashes, secondary=["--tokenizer"],
                    monkeypatch=monkeypatch)
    assert "SUP03_SECONDARY_SOURCES_ACTIVE" in out["gaps"] and out["supply_scope_complete"] is False


def test_secondary_sources_are_this_checks_own_launch_observation():
    surface = {"source_reviewed": False, "args": [], "env": [], "secondary_args": ["--tokenizer"],
               "secondary_env": ["VLLM_MODEL_REDIRECT_PATH"], "arg_forms": FORMS}
    container = {"args": ["--model", "/models", "--tokenizer=/other", "--middleware", "m"],
                 "env": [{"name": "VLLM_MODEL_REDIRECT_PATH", "value": "x"}]}
    active, gaps = rules.secondary_sources(container, ["--middleware", "m"], surface)
    assert active == ["--tokenizer", "VLLM_MODEL_REDIRECT_PATH"]
    assert gaps == ["SUP03_SECONDARY_SURFACE_UNREVIEWED"]
    assert rules.secondary_sources(container, [], None) == (None, ["SUP03_SECONDARY_SURFACE_UNAVAILABLE"])
    # D1: the SUP-04 execution-scope admission functions are not this module's judgment input.
    source = Path(rules.__file__).read_text(encoding="utf-8")
    assert "execution_scope" not in source.replace("SUP-04 실행 범위", "").split('"""', 2)[2]


def test_node_hash_binds_only_an_unchanged_file_opened_before_start():
    attributed = {(0, "w.safetensors"): [{"size": 10, "mtime_ns": 5}]}

    def runner(rows):
        def run(argv, **kwargs):
            assert argv[:6] == ["sudo", "-n", "python3", "-I", "-S", "-B"]
            assert json.loads(kwargs["input_bytes"]) == {"root": "/srv/models", "files": ["w.safetensors"]}
            return {"returncode": 0, "stdout_bytes": json.dumps({"files": rows}).encode(),
                    "capture": {"complete": True, "truncated": False, "timed_out": False}}
        return run

    good = [{"relative": "w.safetensors", "sha256": "c" * 64, "size": 10, "mtime_ns": 5, "ctime_ns": 99}]
    out, codes = rules.node_hashes("/srv/models", ["w.safetensors"], attributed, 100, runner=runner(good))
    assert out == {(0, "w.safetensors"): "c" * 64} and codes == []
    for change in ({"ctime_ns": 100}, {"size": 11}, {"mtime_ns": 6}, {"sha256": None}):
        out, codes = rules.node_hashes("/srv/models", ["w.safetensors"], attributed, 100,
                                       runner=runner([{**good[0], **change}]))
        assert out == {} and codes == ["SUP03_NODE_HASH_UNBOUND"], change
    assert rules.node_hashes(None, ["w"], attributed, 100) == ({}, ["SUP03_NODE_HASH_UNAVAILABLE"])


def _role(role, *, rows, approved, removed=None, copy=None, loaders_ok=True, probe="d" * 64):
    copy = copy or {"config.json": SHA["config"], "generation_config.json": SHA["generation"]}
    return {"schema": rules.ROLE_RECORD_SCHEMA, "check_id": "SUP-03", "role": role, "target_sha256": "1" * 64,
            "producer_sha256": "2" * 64, "probe_source_sha256": probe, "session": "s", "copy": copy,
            "approved": approved, "removed": removed,
            "loaders": [{"name": "vllm_config", "exit": 0 if loaders_ok else 1}],
            "rows": [{"phase": "OPEN", "root": 0, "relative": name, "write": False, "regular": True, "size": 1}
                     for name in rows],
            "hashes": {"model/" + name: digest for name, digest in copy.items()},
            "completeness": {"watched": True, "truncated": False, "gaps": []}}


def test_roles_detect_exactly_the_removed_file_and_the_normal_role_stays_clean():
    normal_list = {"model/config.json": SHA["config"], "model/generation_config.json": SHA["generation"]}
    normal = _role("normal", rows=["config.json", "generation_config.json"], approved=normal_list)
    challenge = _role("challenge", rows=["config.json", "generation_config.json"],
                      approved={"model/config.json": SHA["config"]}, removed="model/generation_config.json")
    for record, role in ((normal, "normal"), (challenge, "challenge")):
        rules.validate_role_record(record, role=role, target_sha256="1" * 64, producer_sha256="2" * 64)
    out = rules.evaluate_roles(normal, challenge, APPROVED)
    assert out["bundle_verified"] and out["normal_clean"] and out["detected"] and out["gaps"] == []
    # A widened challenge list, a removed file the normal role never read or a failed loader detect nothing.
    widened = {**challenge, "approved": normal_list}
    assert not rules.evaluate_roles(normal, widened, APPROVED)["detected"]
    unread = _role("normal", rows=["config.json"], approved=normal_list)
    assert not rules.evaluate_roles(unread, challenge, APPROVED)["detected"]
    failed = _role("challenge", rows=["config.json"], approved={"model/config.json": SHA["config"]},
                   removed="model/generation_config.json", loaders_ok=False)
    assert not rules.evaluate_roles(normal, failed, APPROVED)["detected"]
    # The challenge detection is collected only for a registered role producer (empty registry).
    assert rules.REGISTERED_ROLE_PRODUCERS == frozenset()
    assert rules.role_producer_registered(normal, challenge) is False


def test_role_records_refuse_other_bindings():
    record = _role("normal", rows=[], approved={"model/config.json": SHA["config"]})
    for kwargs in ({"role": "challenge"}, {"target_sha256": "9" * 64}, {"producer_sha256": "9" * 64}):
        arguments = {"role": "normal", "target_sha256": "1" * 64, "producer_sha256": "2" * 64, **kwargs}
        with pytest.raises(ValueError, match="SUP03_ROLE_RECORD_INVALID"):
            rules.validate_role_record(record, **arguments)
    with pytest.raises(ValueError):
        rules.validate_role_record({**record, "extra": 1}, role="normal", target_sha256="1" * 64, producer_sha256="2" * 64)


def test_scope_collection_failure_is_fail_closed(tmp_path):
    """Without a callback manifest the scope part records a code and collects no violation and no PASS input."""
    executor = SimpleNamespace(cfg={}, _kubectl_runner=None)
    check = SimpleNamespace(policy_params=[SimpleNamespace(key="approved_supply_files")])
    ctx = SimpleNamespace(check=check, target={"lab": False}, policy_values={"approved_supply_files": APPROVED},
                          env=SimpleNamespace())
    observations, challenges, summary = kubernetes_supply_scope.collect_scope(
        executor, ctx, template_sha256=SHA["template"], template_path="/t", role_pins=None)
    assert observations["supply_scope_complete"] == {"value": False, "collected": True}
    assert observations["template_consumer_verified"] == {"value": False, "collected": True}
    assert observations["consumed_supply_unapproved"] == {"value": None, "collected": False}
    assert observations["supply_exclusion_challenge_detected"] == {"value": None, "collected": False}
    assert [row["attempted"] for row in challenges] == [False, False, False]
    assert {"SUP03_CALLBACK_PREPARED_UNAVAILABLE", "SUP03_ROLE_INPUTS_UNAVAILABLE"} <= set(summary["diagnostic_codes"])
    assert all(row["observations"]["engine_gpu_boot"] is False for row in challenges)


# --- SUP-04 node execution scope ------------------------------------------------------------

LAUNCH = {"entrypoint": ["/usr/local/bin/vllm-nonroot-entrypoint.sh"], "code_selection_args": [],
          "code_selection_env": []}
# Parser spellings in the shape of the shipped rows' `launch_arg_forms` (fictional alias set).
FORMS = {"underscore_to_dash": True, "dotted_keys": True, "short_aliases": {"-wc": "--worker-cls", "-tp": "--tp-size"},
         "argument_files": ["--config"], "prefix_abbreviation": True}
REVIEWED = {"source_reviewed": True, "args": ["--middleware", "--worker-cls"], "env": ["VLLM_PLUGINS"],
            "secondary_args": [], "secondary_env": [], "arg_forms": FORMS}
SITE = "/cache/home/.local/lib/python3.12/site-packages"


def _raw(*, files=(), upper=(), maps=(), argv=None, env=None, mounts=None):
    environ = {"HOME": "/cache/home", "PYTHONPATH": "/guard-sensor-chain", "VLLM_CACHE_ROOT": "/cache/vllm"}
    environ.update(env or {})
    return {"task_pid": 10, "task_start_ticks": 3, "root_mount_type": "overlay", "files_truncated": False,
            "upper_truncated": False, "upper": list(upper), "files": list(files),
            "mounts": mounts or [{"point": "/", "options": "rw", "type": "overlay", "source": "overlay", "super": ""},
                                 {"point": "/cache", "options": "rw", "type": "ext4", "source": "/dev/x", "super": ""},
                                 {"point": "/guard-sensor-chain", "options": "ro", "type": "ext4", "source": "/dev/x",
                                  "super": ""}],
            "processes": [{"pid": 10, "start_ticks": 3, "uid": 1000,
                           "argv": argv or ["python3", "-m", "vllm", "--middleware", "guard_lifecycle_sensor.Middleware"],
                           "environ": environ, "maps": list(maps)}]}


def _file(path, digest, *, uid=1000, ctime=50):
    # Default: present before the container started (100), so not this run's own output.
    return {"path": path, "size": 1, "uid": uid, "mode": stat.S_IFREG | 0o444, "ctime_ns": ctime, "sha256": digest}


def _classify(raw, overlay=None, surface=REVIEWED, command=None, spec_mounts=None):
    return scope.classify(raw, overlay=overlay, launch=LAUNCH, surface_value=surface,
                          overlay_args=["--middleware", "guard_lifecycle_sensor.Middleware"], engine_uid=1000,
                          started_ns=100, pod_command=command or LAUNCH["entrypoint"], spec_mounts=spec_mounts)


def test_overlay_code_counts_only_on_an_exact_path_and_hash():
    overlay = {"/guard-sensor-chain/sitecustomize.py": "a" * 64, f"{SITE}/byul_owned_trace.pth": "b" * 64}
    files = [_file("/guard-sensor-chain/sitecustomize.py", "a" * 64), _file(f"{SITE}/byul_owned_trace.pth", "b" * 64)]
    out = _classify(_raw(files=files), overlay=overlay)
    assert out["execution_code_unapproved"] == [] and sorted(out["declared_overlay_files"]) == sorted(overlay)
    assert out["gaps"] == []
    # Same name, other bytes: a confirmed unapproved file. A name alone never excludes.
    changed = [_file("/guard-sensor-chain/sitecustomize.py", "c" * 64), files[1]]
    out = _classify(_raw(files=changed), overlay=overlay)
    assert out["execution_code_unapproved"] == [{"kind": "import_path_code", "path": "/guard-sensor-chain/sitecustomize.py",
                                                 "sha256": "c" * 64}]
    out = _classify(_raw(files=files), overlay=None)
    assert len(out["execution_code_unapproved"]) == 2 and "SUP04_OVERLAY_CODE_UNDECLARED" in out["gaps"]


def test_user_site_marker_upper_layer_and_launch_items_are_unapproved():
    raw = _raw(files=[_file(f"{SITE}/byul_sup04_marker.pth", "d" * 64)],
               upper=[{"path": "/usr/lib/python3/dist-packages/evil.py", "mode": stat.S_IFREG | 0o644, "uid": 0,
                       "ctime_ns": 1, "size": 1, "whiteout": False},
                      {"path": "/tmp/data.txt", "mode": stat.S_IFREG | 0o644, "uid": 0, "ctime_ns": 1, "size": 1,
                       "whiteout": False}],
               argv=["python3", "-m", "vllm", "--worker-cls", "x.Worker"], env={"LD_PRELOAD": "/x.so", "VLLM_PLUGINS": "p"})
    out = _classify(raw, overlay={}, command=["/other"])
    kinds = sorted((row["kind"], row.get("path") or row.get("name")) for row in out["execution_code_unapproved"])
    assert kinds == [("code_selection_arg", "--worker-cls"), ("code_selection_env", "LD_PRELOAD"),
                     ("code_selection_env", "VLLM_PLUGINS"), ("entrypoint", "command"),
                     ("import_path_code", f"{SITE}/byul_sup04_marker.pth"),
                     ("upper_layer_code", "/usr/lib/python3/dist-packages/evil.py")]
    # Environment values never leave the classifier, only their SHA-256.
    text = canonical_json(out).decode()
    assert "/x.so" not in text and sha256_hex(b"/x.so") in text


def test_declared_middleware_argument_is_not_a_launch_item():
    out = _classify(_raw(), overlay={})
    assert not [row for row in out["execution_code_unapproved"] if row["kind"] == "code_selection_arg"]
    out = _classify(_raw(argv=["vllm", "--middleware", "other.Module"]), overlay={})
    assert {"kind": "code_selection_arg", "name": "--middleware"} in out["execution_code_unapproved"]


def test_runtime_compile_artifacts_need_every_narrow_condition():
    good = _file("/cache/vllm/torch_compile_cache/abc/rank_0/inductor_cache.py", "e" * 64, ctime=200)
    out = _classify(_raw(files=[good]), overlay={})
    assert out["runtime_compile_artifacts"] == [good["path"]] and out["execution_code_unapproved"] == []
    for change in ({"uid": 0}, {"ctime_ns": 50}):
        out = _classify(_raw(files=[{**good, **change}]), overlay={})
        assert out["execution_code_unapproved"] == [{"kind": "import_path_code", "path": good["path"], "sha256": "e" * 64}]
    data = _file("/cache/vllm/config.bin", "f" * 64, uid=0, ctime=1)  # data, not code
    assert _classify(_raw(files=[data]), overlay={})["execution_code_unapproved"] == []


def test_code_the_engine_uid_wrote_after_start_blocks_pass_without_a_violation():
    late = _file(f"{SITE}/written_at_runtime.py", "e" * 64, ctime=200)
    upper = {"path": "/tmp/torchinductor_engine/k.py", "mode": stat.S_IFREG | 0o644, "uid": 1000, "ctime_ns": 300,
             "size": 1, "whiteout": False}
    out = _classify(_raw(files=[late], upper=[upper]), overlay={})
    assert out["execution_code_unapproved"] == []
    assert out["unattributed_runtime_code"] == sorted([late["path"], upper["path"]])
    assert "SUP04_RUNTIME_CODE_UNATTRIBUTED" in out["gaps"]
    # Another UID's code in the upper layer stays a confirmed fact.
    root_owned = {**upper, "uid": 0}
    out = _classify(_raw(upper=[root_owned]), overlay={})
    assert out["execution_code_unapproved"] == [{"kind": "upper_layer_code", "path": upper["path"]}]


def test_unclassified_mappings_and_unreviewed_lists_only_block_pass():
    driver = "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07"
    mounts = _raw()["mounts"] + [{"point": driver, "options": "ro,nosuid", "type": "ext4", "source": "/dev/x", "super": ""}]
    raw = _raw(maps=[driver, "/usr/lib/libc.so.6"], mounts=mounts)
    out = _classify(raw, overlay={})
    assert out["execution_code_unapproved"] == [] and "SUP04_EXECUTABLE_MAPPING_UNCLASSIFIED" in out["gaps"]
    bound = _classify(raw, overlay={}, spec_mounts={driver})
    assert bound["runtime_injected_driver_libraries"] == [driver] and bound["gaps"] == []
    assert "SUP04_CODE_SELECTION_SURFACE_UNREVIEWED" in _classify(_raw(), overlay={}, surface={**REVIEWED,
                                                                  "source_reviewed": False})["gaps"]


# EXAMPLE data in the shape of the 15th campaign export (GPU node, NVIDIA toolkit CDI/JIT-CDI
# injection): empty mount placeholders, `.so.N`/`.so` symlinks and a regenerated linker cache in
# the upper layer, the driver libraries bind-mounted read-only at the same paths.
DRV = "/usr/lib/x86_64-linux-gnu"
DRV_VERSION = "580.196.07"  # EXAMPLE
BOUND = [f"{DRV}/libcuda.so.{DRV_VERSION}", f"{DRV}/libnvidia-ml.so.{DRV_VERSION}", f"{DRV}/libnvidia-nvvm70.so.4"]
LINKS = {f"{DRV}/libcuda.so.1": f"libcuda.so.{DRV_VERSION}", f"{DRV}/libcuda.so": "libcuda.so.1",
         f"{DRV}/libnvidia-ml.so.1": f"libnvidia-ml.so.{DRV_VERSION}", f"{DRV}/libnvidia-ml.so": "libnvidia-ml.so.1",
         f"{DRV}/libnvidia-nvvm70.so": "libnvidia-nvvm70.so.4"}
CDI_HOOK = "/usr/bin/nvidia-cdi-hook"


def _upper(path, *, kind="file", uid=0, size=0, link=None):
    mode = (stat.S_IFLNK | 0o777) if kind == "link" else (stat.S_IFREG | 0o644)
    return {"path": path, "size": size, "uid": uid, "mode": mode, "ctime_ns": 1, "whiteout": False, "link": link}


def _driver_upper():
    return ([_upper(path) for path in BOUND] + [_upper(path, kind="link", size=len(target), link=target)
                                                 for path, target in LINKS.items()]
            + [_upper("/etc/ld.so.cache", size=40960)])


def _driver_mounts(options="ro,nosuid,nodev,relatime", points=BOUND):
    return _raw()["mounts"] + [{"point": point, "options": options, "type": "ext4", "source": "/dev/root", "super": "rw"}
                               for point in points]


def _spec(*, mounts=None, options=("ro", "nosuid", "nodev", "bind"), hooks=True):
    rows = [{"destination": path, "type": "bind", "source": path, "options": list(options)}
            for path in (BOUND if mounts is None else mounts)]
    spec = {"ociVersion": "1.2.0", "mounts": [{"destination": "/proc", "type": "proc", "source": "proc"}, *rows]}
    if hooks:
        spec["hooks"] = {"createContainer": [
            {"path": CDI_HOOK, "args": ["nvidia-cdi-hook", "create-symlinks", "--link",
                                         f"libcuda.so.1::{DRV}/libcuda.so"]},
            {"path": CDI_HOOK, "args": ["nvidia-cdi-hook", "update-ldcache", "--folder", DRV]}]}
    return spec


def _driver_raw(*, upper=None, mounts=None):
    return _raw(upper=_driver_upper() if upper is None else upper, mounts=mounts or _driver_mounts(),
                maps=[BOUND[0], BOUND[1]])


def _unapproved_paths(out):
    return sorted(row["path"] for row in out["execution_code_unapproved"] if row["kind"] == "upper_layer_code")


def test_gpu_runtime_driver_files_bound_to_the_executed_spec_are_not_unapproved_code():
    evidence = scope.runtime_spec_evidence(_spec())
    assert evidence["driver_mounts"] == sorted(BOUND) and evidence["ldcache_hook"] is True
    assert [hook["stage"] for hook in evidence["toolkit_hooks"]] == ["createContainer", "createContainer"]
    out = _classify_spec(_driver_raw(), _spec())
    assert out["execution_code_unapproved"] == [] and out["gaps"] == []
    files = {row["path"]: (row["kind"], row["bound_to"]) for row in out["runtime_injected_driver_files"]}
    assert files == {**{path: ("bind_mount_target", path) for path in BOUND},
                     f"{DRV}/libcuda.so.1": ("driver_symlink", BOUND[0]), f"{DRV}/libcuda.so": ("driver_symlink", BOUND[0]),
                     f"{DRV}/libnvidia-ml.so.1": ("driver_symlink", BOUND[1]),
                     f"{DRV}/libnvidia-ml.so": ("driver_symlink", BOUND[1]),
                     f"{DRV}/libnvidia-nvvm70.so": ("driver_symlink", BOUND[2]),
                     "/etc/ld.so.cache": ("ld_cache", None)}
    # The executable mappings of the bound libraries are classified by the same spec (step 4).
    assert out["runtime_injected_driver_libraries"] == [BOUND[0], BOUND[1]] and out["unclassified_mappings"] == []
    assert out["runtime_spec"] == evidence


def _classify_spec(raw, spec):
    return scope.classify(raw, overlay={}, launch=LAUNCH, surface_value=REVIEWED,
                          overlay_args=["--middleware", "guard_lifecycle_sensor.Middleware"], engine_uid=1000,
                          started_ns=100, pod_command=LAUNCH["entrypoint"],
                          runtime_spec=scope.runtime_spec_evidence(spec) if spec is not None else None)


def test_15th_run_shape_without_the_executed_spec_stays_unapproved_and_unclassified():
    everything = sorted(row["path"] for row in _driver_upper())
    # No executed spec read, or the container record only (no driver mounts, no hooks): the
    # same names are not bound, so they stay unapproved and the mappings stay unclassified.
    for spec in (None, {"mounts": [{"destination": "/proc", "type": "proc", "source": "proc"}]}):
        out = _classify_spec(_driver_raw(), spec)
        assert _unapproved_paths(out) == everything and out["runtime_injected_driver_files"] == []
        assert out["unclassified_mappings"] == [BOUND[0], BOUND[1]]
        assert "SUP04_EXECUTABLE_MAPPING_UNCLASSIFIED" in out["gaps"]


def test_driver_file_names_without_a_read_only_exact_binding_stay_unapproved():
    libcuda = {BOUND[0], f"{DRV}/libcuda.so.1", f"{DRV}/libcuda.so"}
    # Writable bind in the spec.
    out = _classify_spec(_driver_raw(), _spec(options=("rw", "nosuid", "nodev", "bind")))
    assert _unapproved_paths(out) == sorted(row["path"] for row in _driver_upper())
    # Read-only in the spec, but the mount live at the path is writable (or a later rw mount covers it).
    out = _classify_spec(_driver_raw(mounts=_driver_mounts(points=BOUND[1:]) + [
        {"point": BOUND[0], "options": "rw,relatime", "type": "ext4", "source": "/dev/root", "super": "rw"}]), _spec())
    assert set(_unapproved_paths(out)) == libcuda
    covered = _driver_mounts() + [{"point": BOUND[0], "options": "rw", "type": "tmpfs", "source": "tmpfs", "super": "rw"}]
    assert set(_unapproved_paths(_classify_spec(_driver_raw(mounts=covered), _spec()))) == libcuda
    # Wrong path: the spec binds another destination than the upper-layer file.
    out = _classify_spec(_driver_raw(), _spec(mounts=[f"/usr/lib64/libcuda.so.{DRV_VERSION}", *BOUND[1:]]))
    assert set(_unapproved_paths(out)) == libcuda
    # Wrong source file name for the same destination.
    spec = _spec()
    spec["mounts"][1]["source"] = "/opt/payload/libcuda.so.1"
    assert set(_unapproved_paths(_classify_spec(_driver_raw(), spec))) == libcuda
    # A non-empty file at the bound destination is not the runtime's placeholder.
    upper = [row if row["path"] != BOUND[0] else {**row, "size": 4096} for row in _driver_upper()]
    assert _unapproved_paths(_classify_spec(_driver_raw(upper=upper), _spec())) == [BOUND[0]]


def test_extra_unknown_libraries_and_unhooked_cache_stay_unapproved():
    extra = [_upper(f"{DRV}/libevil.so", size=100),
             _upper(f"{DRV}/libnvidia-evil.so.1", kind="link", link="/opt/payload/libnvidia-evil.so.1"),
             _upper(f"{DRV}/libnvidia-loop.so", kind="link", link="libnvidia-loop.so"),
             _upper(f"{DRV}/libnvidia-ml.so.2", kind="link", uid=1001, link=f"libnvidia-ml.so.{DRV_VERSION}"),
             _upper(f"{DRV}/libnvidia-cfg.so.{DRV_VERSION}")]  # empty file, but no spec mount for it
    out = _classify_spec(_driver_raw(upper=_driver_upper() + extra), _spec())
    assert _unapproved_paths(out) == sorted(row["path"] for row in extra)
    # Without a toolkit hook in the spec: placeholders still bind to the mounts, but neither the
    # symlinks nor the linker cache are attributed to the runtime.
    out = _classify_spec(_driver_raw(), _spec(hooks=False))
    assert _unapproved_paths(out) == sorted([*LINKS, "/etc/ld.so.cache"])
    # Changed after the container start second (started_ns=100 floored): not the runtime hooks,
    # so the same bound names stay unapproved (root is not the engine UID here).
    late = [{**row, "ctime_ns": 100 + scope.START_RESOLUTION_NS} for row in _driver_upper()]
    out = _classify_spec(_driver_raw(upper=late), _spec())
    assert _unapproved_paths(out) == sorted(row["path"] for row in late)
    assert out["runtime_injected_driver_files"] == []
    # A toolkit hook other than update-ldcache does not attribute the cache.
    spec = _spec()
    spec["hooks"]["createContainer"] = spec["hooks"]["createContainer"][:1]
    assert _unapproved_paths(_classify_spec(_driver_raw(), spec)) == ["/etc/ld.so.cache"]
    # Another program with the hook's arguments is not a toolkit hook.
    spec = _spec()
    for hook in spec["hooks"]["createContainer"]:
        hook["path"] = "/tmp/fake-hook"
    assert _unapproved_paths(_classify_spec(_driver_raw(), spec)) == sorted([*LINKS, "/etc/ld.so.cache"])


def test_executed_spec_is_read_from_the_task_bundle_bound_by_init_pid():
    cid = "c" * 64
    bundle = f"{scope.RUNTIME_BUNDLE_ROOT}/{cid}"
    calls = []

    def runner(argv, **kwargs):
        calls.append(argv)
        if argv[2] == "cat":
            body = {f"{bundle}/init.pid": b"10\n", f"{bundle}/config.json": json.dumps(_spec()).encode()}[argv[-1]]
            return {"returncode": 0, "stdout_bytes": body, "capture": {"complete": True, "truncated": False}}
        raw = _driver_raw()
        raw["task_pid"] = json.loads(kwargs["input_bytes"])["pid"]
        return {"returncode": 0, "stdout_bytes": json.dumps(raw).encode(),
                "capture": {"complete": True, "truncated": False, "timed_out": False}}

    out = scope.collect({"pid": 10, "start_ticks": 3}, target={}, launch=LAUNCH, surface_value=REVIEWED, engine_uid=None,
                        started_ns=100, pod_command=LAUNCH["entrypoint"], container_id=cid, runner=runner)
    assert ["sudo", "-n", "cat", "--", f"{bundle}/config.json"] in calls
    assert not [row for row in out["execution_code_unapproved"] if row["kind"] == "upper_layer_code"]
    assert len(out["runtime_injected_driver_files"]) == len(_driver_upper())
    assert "SUP04_RUNTIME_SPEC_UNAVAILABLE" not in out["gaps"]
    # The bundle of another task (init.pid differs) or a bad id is not evidence for this task.
    assert scope.executed_runtime_spec(cid, 11, runner=runner) is None
    assert scope.executed_runtime_spec("x" * 64, 10, runner=runner) is None
    out = scope.collect({"pid": 11, "start_ticks": 3}, target={}, launch=LAUNCH, surface_value=REVIEWED, engine_uid=None,
                        started_ns=100, pod_command=LAUNCH["entrypoint"], container_id=cid, runner=runner)
    assert "SUP04_RUNTIME_SPEC_UNAVAILABLE" in out["gaps"] and out["runtime_injected_driver_files"] == []


def test_shipped_surface_rows_are_unreviewed_candidates():
    from guard.adapters import code_selection_surface
    for version in ("0.30.0", "0.31.0"):
        row = code_selection_surface.lookup("vllm", version)
        assert row["source_reviewed"] is False and "--middleware" in row["args"]
    assert code_selection_surface.lookup("vllm", "9.9.9") is None
    assert code_selection_surface.lookup("sglang", "0.30.0") is None


def test_overlay_code_declaration_is_closed():
    from guard.collectors import sensor_chain
    from guard.executors.kubernetes_normal_startup_load import SENSOR_OVERLAY_SCHEMA
    base = {"guard_sensor_overlay": {"schema": SENSOR_OVERLAY_SCHEMA,
                                     "env": {"PYTHONPATH": sensor_chain.pythonpath({"engine_callbacks": None})},
                                     "args": ["--middleware", "guard_lifecycle_sensor.Middleware"]}}
    declared = {"schema": scope.OVERLAY_CODE_SCHEMA, "files": [{"path": "/a/b.py", "sha256": "a" * 64}],
                "args": ["--middleware", "guard_lifecycle_sensor.Middleware"]}
    assert scope.overlay_code({**base, "guard_overlay_code": declared}) == {"/a/b.py": "a" * 64}
    assert scope.overlay_code({}) is None
    for broken in ({**declared, "files": []}, {**declared, "args": []},
                   {**declared, "files": [{"path": "a/b.py", "sha256": "a" * 64}]},
                   {**declared, "files": [{"path": "/a/../b.py", "sha256": "a" * 64}]},
                   {**declared, "extra": 1}):
        with pytest.raises(scope.NodeScopeError, match="SUP04_OVERLAY_CODE_DECLARATION_INVALID"):
            scope.overlay_code({**base, "guard_overlay_code": broken})


def test_node_scope_needs_stable_reads_of_the_proved_task():
    calls = []

    def runner(argv, **kwargs):
        calls.append(json.loads(kwargs["input_bytes"]))
        raw = _raw()
        if len(calls) == 3:
            raw["processes"][0]["start_ticks"] = 4  # A restarted process between the reads.
        return {"returncode": 0, "stdout_bytes": json.dumps(raw).encode(),
                "capture": {"complete": True, "truncated": False, "timed_out": False}}

    out = scope.collect({"pid": 10, "start_ticks": 3}, target={}, launch=LAUNCH, surface_value=REVIEWED, engine_uid=None,
                        started_ns=100, pod_command=LAUNCH["entrypoint"], runner=runner)
    assert calls[0] == {"pid": 10, "dirs": []} and calls[1]["dirs"] == calls[2]["dirs"]
    assert "/cache/home/.local/lib" in calls[1]["dirs"] and "/guard-sensor-chain" in calls[1]["dirs"]
    assert out["complete"] is False and "SUP04_NODE_SCOPE_PROCESSES_CHANGED" in out["gaps"]
    assert "environ" not in canonical_json(out).decode().replace("environment_", "")
    with pytest.raises(scope.NodeScopeError, match="SUP04_NODE_SCOPE_READ_UNAVAILABLE"):
        scope.run_reader(10, [], runner=lambda argv, **kwargs: {"returncode": 1})


# --- Before-main window configuration and coordinator ---------------------------------------

def test_before_main_checks_need_the_phased_mode_and_keep_only_closed_extras(tmp_path):
    assert SUPPLY_WINDOW_BEFORE_MAIN_CHECKS == {"SUP-03", "SUP-04"} <= SUPPLY_WINDOW_SUPPORTED_CHECKS
    config = _phased_config(tmp_path)
    assert supply_window_settings(config) == {"checks": frozenset({"SUP-03", "SUP-04", "SUP-05"}), "wait_seconds": 5}
    after_only = deepcopy(config)
    after_only["update"]["supply_window"]["mode"] = "after_main"
    phased_without = deepcopy(config)
    phased_without["update"]["supply_window"]["checks"] = ["SUP-05"]
    for broken in (after_only, phased_without):
        with pytest.raises(ValueError, match=f"^{SUPPLY_WINDOW_ERROR}$"):
            supply_window_settings(broken)
    for side in SIDES:
        roles = supply_window_roles(for_side(config, side), "SUP-04")
        assert set(roles) == {"normal", "challenge"}
    for change in ({"node_image_verification": "local-k3s-containerd-v1"}, {"callback_prepared": "/x"},
                   {"other": True}):
        broken = deepcopy(config)
        broken["sides"]["baseline"]["check_config"]["SUP-04"].update(change)
        with pytest.raises(ValueError, match=f"^{SUPPLY_WINDOW_ERROR}$"):
            supply_window_roles(for_side(broken, "baseline"), "SUP-04")
    # The SUP-03 callback manifest is a bound input; the role files are deferred.
    found = {tuple(field): late for field, _, late in requested_input_paths(config)}
    assert found[("sides", "baseline", "check_config", "SUP-03", "callback_prepared")] is False
    assert found[("sides", "baseline", "check_config", "SUP-03", "normal", "prepared")] == "owned-supply-window/1"


def test_campaign_build_asks_for_the_phased_window_for_sup03_and_sup04():
    from tests.builders import environment
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in SIDES}
    checks = ["SUP-03", "SUP-04", "SUP-05", "PLT-01"]
    sides = {side: {"check_config": {cid: {role: {name: f"/published/{side}/{cid}/{role}-{name}.json"
                                                  for name in ("target", "prepared")} for role in ("normal", "challenge")}
                                     for cid in ("SUP-03", "SUP-04", "SUP-05")},
                    "run_binding": {cid: {"record_producer": f"/producer/{side}/producer.pyz"}
                                    for cid in ("SUP-03", "SUP-04", "SUP-05")}} for side in SIDES}
    for side in SIDES:
        sides[side]["check_config"]["SUP-03"]["callback_prepared"] = f"/owned/{side}/engine-callbacks/manifest.json"
        sides[side]["check_config"]["SUP-04"]["node_image_verification"] = "local-containerd-v1"
    on = campaign.build(PACK, envs, checks, targets, sides=sides, supply_window={"checks": ["SUP-03", "SUP-04", "SUP-05"]})
    assert on["update"]["supply_window"]["mode"] == "phased"
    assert "SUP-03" not in on["check_config"] and "SUP-04" not in on["check_config"]
    assert supply_window_settings(on)["checks"] == {"SUP-03", "SUP-04", "SUP-05"}
    after_only = campaign.build(PACK, envs, checks, targets, sides=sides, supply_window={"checks": ["SUP-05"]})
    assert after_only["update"]["supply_window"]["mode"] == "after_main"


def _phased_config(folder):
    config = {"executors": {"supply_boot": "kubernetes", "container_config": "kubernetes",
                            "template_validation": "kubernetes"},
              "update": {"mode": "external", REVIEWED_NORMAL_OPTION: True,
                         "allowed_checks": ["SUP-03", "SUP-04", "SUP-05", "PLT-01"],
                         "kubernetes_candidate_binding": "after_baseline",
                         "supply_window": {"mode": "phased", "checks": ["SUP-03", "SUP-04", "SUP-05"], "wait_seconds": 5}},
              "sides": {}}
    for side in SIDES:
        root = folder / side
        root.mkdir(parents=True, exist_ok=True)
        producer = root / "producer.pyz"
        producer.write_bytes(b"# EXAMPLE producer " + side.encode())
        main = root / "main-target.json"
        main.write_text('{"EXAMPLE": "main"}')
        callback = root / "callback-manifest.json"
        callback.write_text('{"EXAMPLE": "callback manifest"}')
        roles = {cid: {role: {name: str(root / cid / f"{role}-{name}.json") for name in ("target", "prepared")}
                       for role in ("normal", "challenge")} for cid in ("SUP-03", "SUP-04", "SUP-05")}
        roles["SUP-03"]["callback_prepared"] = str(callback)
        roles["SUP-04"]["node_image_verification"] = "local-containerd-v1"
        config["sides"][side] = {
            "supply_boot": {"target": str(main)}, "container_config": {"target": str(main)},
            "template_validation": {"target": str(main)}, "check_config": roles,
            "run_binding": {cid: {"record_producer": str(producer)} for cid in roles}}
    return config


def test_coordinator_runs_the_before_main_checks_before_every_main_check(tmp_path, monkeypatch):
    from tests.test_supply_window import _Clock, _Transition
    config = _phased_config(tmp_path)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    clock = _Clock()

    def announce(side, phase, marker, checks):
        path = run_dir / (f"{side}-supply-window.json" if phase == "after" else f"{side}-supply-window-before.json")
        if not (run_dir / marker).exists() or path.exists():
            return
        attempt = (run_dir / marker).read_text().strip()
        document = {"schema": "byul-supply-window/1", "side": side, "attempt_id": attempt, "checks": {}}
        for cid in checks:
            entry = {}
            for role in ("normal", "challenge"):
                entry[role] = {}
                for name in ("target", "prepared"):
                    file = Path(config["sides"][side]["check_config"][cid][role][name])
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text(json.dumps({"EXAMPLE": [side, cid, role, name]}))
                    entry[role][name] = {"path": str(file), "sha256": sha256_hex(file.read_bytes())}
            document["checks"][cid] = entry
        path.write_text(json.dumps(document))

    def sleep(seconds):
        clock.now += seconds
        for side in SIDES:
            announce(side, "before", f"{side}-main-ready.txt", ("SUP-03", "SUP-04"))
            announce(side, "after", f"{side}-main-dispatched.txt", ("SUP-05",))

    monkeypatch.setattr(application, "_supply_window_clock", clock)
    monkeypatch.setattr(application, "_supply_window_sleep", sleep)
    monkeypatch.setattr(application, "_kubernetes_transition", lambda *args: _Transition())
    monkeypatch.setattr(application, "_finalize_shared_session", lambda *args: None)
    calls = []

    def fake_dispatch(store, pack, plan, cfg, *, only_side, check_ids=None):
        side_cfg = cfg.side_configs[only_side.value]
        calls.append((only_side.value, check_ids, sorted(side_cfg.supply_window_digests),
                      sorted(path.name for path in run_dir.glob("*.txt"))))
        return [SimpleNamespace(check_id=check, side=only_side, data_origin=DataOrigin.MEASURED,
                                execution=SimpleNamespace(status=ExecStatus.COMPLETED, abort_reason=None,
                                                          attempt_id=cfg.attempt_id, cleanup_errors=()))
                for check in sorted(check_ids)]

    monkeypatch.setattr(application, "run_plan_locked", fake_dispatch)
    plan = SimpleNamespace(items=[SimpleNamespace(check_id=cid, selected=True)
                                  for cid in ("PLT-01", "SUP-03", "SUP-04", "SUP-05")])
    application._run_update_sides(
        Store(tmp_path / "store"), PACK, plan, [SimpleNamespace(), SimpleNamespace()], config, run_dir,
        ("external", {side: for_side(config, side) for side in SIDES}, {}), [], False, {}, {}, None)
    baseline = [call for call in calls if call[0] == "baseline"]
    assert [call[1] for call in baseline] == [frozenset({"SUP-03", "SUP-04"}), frozenset({"PLT-01"}),
                                              frozenset({"SUP-05"})]
    # Before-main checks run with their pins after main-ready and before anything else.
    assert baseline[0][2] == ["SUP-03", "SUP-04"]
    assert baseline[0][3] == ["attempt.txt", "baseline-main-ready.txt"]
    assert baseline[1][3] == ["attempt.txt", "baseline-before-dispatched.txt", "baseline-main-ready.txt"]
    assert baseline[2][2] == ["SUP-03", "SUP-04", "SUP-05"]
    assert (run_dir / "candidate-before-dispatched.txt").exists()


def test_before_main_dispatch_keeps_the_main_target_and_passes_the_pins():
    source = (ROOT / "src/guard/core/run.py").read_text(encoding="utf-8")
    assert '"_supply_window_role_digests": dict(window_pins)' in source
    # SUP-03's reviewed entry has no option, so it would match any section; a window check never takes it.
    from guard.core.reviewed_normal_dispatch import uses_reviewed_entry
    assert uses_reviewed_entry("SUP-03", {"target": "t", "normal": {}, "challenge": {}}) is True
    assert "check.id not in window_checks" in source
    registry = (ROOT / "src/guard/executors/registry.py").read_text(encoding="utf-8")
    assert registry.count('supply_window_role_digests=cfg.get("_supply_window_role_digests")') == 2


def test_role_inputs_are_read_only_through_the_pins(tmp_path):
    from guard.executors import supply_window_inputs
    cfg = {}
    pins = {}
    for role in ("normal", "challenge"):
        target, prepared = tmp_path / f"{role}-target.json", tmp_path / f"{role}-prepared.json"
        target.write_text(json.dumps({"lab": True, "role": role}))
        prepared.write_text(json.dumps({"role": role}))
        cfg[role] = {"target": str(target), "prepared": str(prepared)}
        pins[role] = sha256_hex(prepared.read_bytes())
        pins[role + "_target"] = sha256_hex(target.read_bytes())
    pins["record_producer"] = "0" * 64
    roles = supply_window_inputs.read_roles(cfg, pins)
    assert roles["normal"]["target_sha256"] == sha256_hex(canonical_json({"lab": True, "role": "normal"}))
    Path(cfg["challenge"]["prepared"]).write_text('{"role": "changed"}')
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_ROLE_INPUT_CHANGED"):
        supply_window_inputs.read_roles(cfg, pins)
    with pytest.raises(ValueError, match="SUPPLY_WINDOW_ROLE_INPUTS_UNPINNED"):
        supply_window_inputs.read_roles(cfg, {k: v for k, v in pins.items() if k != "record_producer"})


# --- Adversarial review fixes (evidence honesty) --------------------------------------------

def test_sup04_findings_need_a_bound_scan_with_the_overlay_declared():
    """An unbound or overlay-undeclared scan collects no confirmed violation (no false CONFIRMED_VIOLATION)."""
    from guard.executors.kubernetes_image_approval import UNBOUND_SCAN_GAPS, confirmed_execution_code
    guard_file = _file("/guard-sensor-chain/sitecustomize.py", "a" * 64)
    undeclared = _classify(_raw(files=[guard_file]), overlay=None)
    assert undeclared["execution_code_unapproved"]  # listed in the evidence document
    assert confirmed_execution_code(undeclared, REVIEWED) == (None, ["SUP04_EXECUTION_FINDINGS_UNBOUND"])
    for code in UNBOUND_SCAN_GAPS:
        document = {"gaps": [code], "execution_code_unapproved": [{"kind": "upper_layer_code", "path": "/x.py"}]}
        assert confirmed_execution_code(document, REVIEWED)[0] is None
    assert confirmed_execution_code(None, REVIEWED) == (None, [])
    # A bound scan keeps its facts.
    bound = {"gaps": ["SUP04_NODE_SCOPE_TRUNCATED"],
             "execution_code_unapproved": [{"kind": "upper_layer_code", "path": "/x.py"}]}
    assert confirmed_execution_code(bound, REVIEWED) == ([{"kind": "upper_layer_code", "path": "/x.py"}], [])


def test_sup04_launch_items_from_an_unreviewed_list_are_not_findings():
    from guard.executors.kubernetes_image_approval import confirmed_execution_code
    raw = _raw(argv=["python3", "-m", "vllm", "--worker-cls", "x.Worker"], env={"LD_PRELOAD": "/x.so", "VLLM_PLUGINS": "p"})
    unreviewed = {**REVIEWED, "source_reviewed": False}
    out = _classify(raw, overlay={}, surface=unreviewed, command=["/other"])
    kept, codes = confirmed_execution_code(out, unreviewed)
    assert sorted((row["kind"], row.get("name")) for row in kept) == [("code_selection_env", "LD_PRELOAD"),
                                                                      ("entrypoint", "command")]
    assert codes == ["SUP04_LAUNCH_ITEMS_UNREVIEWED_NOT_FINDINGS"]
    assert "SUP04_CODE_SELECTION_SURFACE_UNREVIEWED" in out["gaps"]  # PASS stays blocked
    reviewed_out = _classify(raw, overlay={}, surface=REVIEWED, command=["/other"])
    assert confirmed_execution_code(reviewed_out, REVIEWED) == (reviewed_out["execution_code_unapproved"], [])
    assert confirmed_execution_code(reviewed_out, None)[0] != reviewed_out["execution_code_unapproved"]


def _scope_with_roles(monkeypatch, roles):
    from guard.executors import supply_window_inputs
    monkeypatch.setattr(supply_window_inputs, "read_roles", lambda cfg, pins: {
        role: {"prepared": roles[role], "target_sha256": "1" * 64} for role in ("normal", "challenge")})
    executor = SimpleNamespace(cfg={}, _kubectl_runner=None)
    check = SimpleNamespace(policy_params=[SimpleNamespace(key="approved_supply_files")])
    ctx = SimpleNamespace(check=check, target={"lab": False}, policy_values={"approved_supply_files": APPROVED},
                          env=SimpleNamespace())
    return kubernetes_supply_scope.collect_scope(executor, ctx, template_sha256=SHA["template"], template_path="/t",
                                                 role_pins={"record_producer": "2" * 64})


def _role_pair(**normal_changes):
    normal_list = {"model/config.json": SHA["config"], "model/generation_config.json": SHA["generation"]}
    normal = _role("normal", rows=["config.json", "generation_config.json"], approved=normal_list)
    normal.update(normal_changes)
    challenge = _role("challenge", rows=["config.json", "generation_config.json"],
                      approved={"model/config.json": SHA["config"]}, removed="model/generation_config.json")
    return {"normal": normal, "challenge": challenge}


def test_sup03_role_challenges_are_not_attempted_for_an_unregistered_role_producer(monkeypatch):
    observations, challenges, summary = _scope_with_roles(monkeypatch, _role_pair())
    assert summary["roles"]["detected"] is True and summary["roles"]["bundle_verified"] is True
    assert observations["supply_exclusion_challenge_detected"] == {"value": None, "collected": False}
    assert [row["attempted"] for row in challenges] == [False, False, False]
    assert "SUP03_ROLE_PRODUCER_NOT_REGISTERED" in summary["diagnostic_codes"]


def test_sup03_role_gaps_leave_the_challenge_undetected(monkeypatch):
    monkeypatch.setattr(rules, "REGISTERED_ROLE_PRODUCERS", frozenset({"d" * 64}))
    observations, challenges, _ = _scope_with_roles(monkeypatch, _role_pair())
    assert observations["supply_exclusion_challenge_detected"] == {"value": True, "collected": True}
    assert [row["attempted"] for row in challenges] == [False, True, True]
    unwatched = _role_pair(completeness={"watched": False, "truncated": False, "gaps": []})
    observations, _, summary = _scope_with_roles(monkeypatch, unwatched)
    assert summary["roles"]["detected"] is True and "SUP03_ROLE_NATIVE_READS_UNWATCHED" in summary["roles"]["gaps"]
    assert observations["supply_exclusion_challenge_detected"] == {"value": False, "collected": True}


def test_sup04_missing_pod_command_is_a_gap_not_an_unapproved_entrypoint():
    # No explicit Pod command (image entrypoint, covered by the digest) is not a launch fact.
    out = scope.classify(_raw(), overlay={}, launch=LAUNCH, surface_value=REVIEWED,
                         overlay_args=["--middleware", "guard_lifecycle_sensor.Middleware"], engine_uid=1000,
                         started_ns=100, pod_command=None)
    assert not [row for row in out["execution_code_unapproved"] if row["kind"] == "entrypoint"]
    assert "SUP04_LAUNCH_COMMAND_UNAVAILABLE" in out["gaps"]
    assert _classify(_raw(), overlay={}, command=["/other"])["execution_code_unapproved"] == [
        {"kind": "entrypoint", "name": "command"}]


SEVERAL = {"entrypoints": [["/usr/local/bin/vllm-nonroot-entrypoint.sh"], ["python3", "-m", "sglang.launch_server"]],
           "code_selection_args": [], "code_selection_env": []}


@pytest.mark.parametrize("command, approved", [(["/usr/local/bin/vllm-nonroot-entrypoint.sh"], True),
                                               (["python3", "-m", "sglang.launch_server"], True),
                                               (["python3", "-m", "sglang.launch_server", "--x"], False),
                                               (["python3", "-m"], False), (["/other"], False)])
def test_sup04_several_approved_launches_match_only_an_exact_listed_command(command, approved):
    # 2026-12-13 VE-NURI amendment: more than one approved engine launch, each an exact Pod command.
    launch = scope.validate_launch_policy(deepcopy(SEVERAL))
    assert scope.approved_entrypoints(launch) == SEVERAL["entrypoints"]
    assert scope.approved_entrypoints(LAUNCH) == [LAUNCH["entrypoint"]]
    out = scope.classify(_raw(), overlay={}, launch=launch, surface_value=REVIEWED,
                         overlay_args=["--middleware", "guard_lifecycle_sensor.Middleware"], engine_uid=1000,
                         started_ns=100, pod_command=command)
    entrypoint_items = [row for row in out["execution_code_unapproved"] if row["kind"] == "entrypoint"]
    assert entrypoint_items == ([] if approved else [{"kind": "entrypoint", "name": "command"}])


@pytest.mark.parametrize("damage", [
    lambda v: {**v, "entrypoint": ["/usr/local/bin/vllm-nonroot-entrypoint.sh"]},
    lambda v: {**v, "entrypoints": []},
    lambda v: {**v, "entrypoints": [["python3"], ["python3"]]},
    lambda v: {**v, "entrypoints": [[]]},
    lambda v: {**v, "entrypoints": [["python3", ""]]},
    lambda v: {**v, "entrypoints": ["python3"]},
    lambda v: {**v, "entrypoints": [["python3", 1]]},
    lambda v: {key: value for key, value in v.items() if key != "code_selection_env"},
    lambda v: {**v, "code_selection_args": ["--x", "--x"]},
])
def test_sup04_approved_launch_shapes_stay_closed(damage):
    with pytest.raises(ValueError):
        scope.validate_launch_policy(damage(deepcopy(SEVERAL)))


def test_callback_prepared_binds_only_as_an_executor_input_not_inside_a_record_input():
    # The SUP-06 worker-shard record input already names `callback_prepared`; its recipe is unchanged.
    config = {"supply_boot": {"normal": {"worker_shard_input": {"path": "/r/record.json",
                                                                "callback_prepared": "/r/manifest.json"}}},
              "template_validation": {"callback_prepared": "/owned/engine-callbacks/manifest.json"}}
    found = {tuple(field) for field, _, _ in requested_input_paths(config)}
    assert ("supply_boot", "normal", "worker_shard_input", "path") in found
    assert ("supply_boot", "normal", "worker_shard_input", "callback_prepared") not in found
    assert ("template_validation", "callback_prepared") in found


# --- Launch argument spellings (2026-12-07, `launch_arg_forms`) -------------------------------

def test_sup04_parser_spellings_fold_onto_the_listed_name():
    for spelling in (["--worker_cls", "x.W"], ["--worker-cls=x.W"], ["--worker_cls.key", "v"], ["-wc", "x.W"],
                     ["-wc=x.W"]):
        out = _classify(_raw(argv=["vllm", "serve", "/models", *spelling]), overlay={})
        assert {"kind": "code_selection_arg", "name": "--worker-cls"} in out["execution_code_unapproved"], spelling
        assert "SUP04_LAUNCH_ARG_FORM_UNRESOLVED" not in out["gaps"], spelling
    # An unlisted option, a short alias of an unlisted option and a value are not launch items.
    out = _classify(_raw(argv=["vllm", "serve", "/models", "-tp", "1", "--port", "8000"]), overlay={})
    assert not [row for row in out["execution_code_unapproved"] if row["kind"] == "code_selection_arg"]
    assert out["gaps"] == []


def test_sup04_argument_files_and_abbreviations_keep_the_scope_open_without_a_fact():
    for argv in (["--config", "/x.yaml"], ["--config=/x.yaml"], ["--worker-c", "x.W"], ["--conf", "/x.yaml"],
                 ["-w", "x.W"]):
        out = _classify(_raw(argv=["vllm", "serve", "/models", *argv]), overlay={})
        assert "SUP04_LAUNCH_ARG_FORM_UNRESOLVED" in out["gaps"], argv
        assert not [row for row in out["execution_code_unapproved"] if row["kind"] == "code_selection_arg"], argv


def test_a_registered_short_alias_is_exact_not_an_abbreviation_of_its_long_name():
    from guard.executors import launch_arg_forms
    # `-tp` spells exactly the unlisted `--tp-size`, which is a prefix of the listed `--tp-size-cls`:
    # the alias is not reported. The long spelling `--tp-size` stays unresolved: without the release's
    # full registered option set it cannot be told from an abbreviation of the listed name (fail-closed).
    assert launch_arg_forms.match(["-tp", "1"], ["--tp-size-cls"], FORMS) == ([], [])
    assert launch_arg_forms.match(["--tp-size", "1"], ["--tp-size-cls"], FORMS) == (
        [], ["prefix_abbreviation:--tp-size"])


def test_sup04_declared_middleware_is_excused_once_in_its_exact_spelling():
    declared = ["python3", "-m", "vllm", "--middleware", "guard_lifecycle_sensor.Middleware"]
    assert not [row for row in _classify(_raw(argv=declared), overlay={})["execution_code_unapproved"]
                if row["kind"] == "code_selection_arg"]
    for extra in (["--middleware=other.M"], ["--middleware", "other.M"], ["--middleware.x", "y"]):
        out = _classify(_raw(argv=declared + extra), overlay={})
        assert {"kind": "code_selection_arg", "name": "--middleware"} in out["execution_code_unapproved"], extra


def test_missing_parser_forms_keep_exact_matching_and_report_it():
    bare = {key: value for key, value in REVIEWED.items() if key != "arg_forms"}
    out = _classify(_raw(argv=["vllm", "--worker_cls", "x.W"]), overlay={}, surface=bare)
    assert "SUP04_LAUNCH_ARG_FORMS_UNAVAILABLE" in out["gaps"]
    assert not [row for row in out["execution_code_unapproved"] if row["kind"] == "code_selection_arg"]
    surface = {"source_reviewed": True, "args": [], "env": [], "secondary_args": ["--tokenizer"], "secondary_env": []}
    active, gaps = rules.secondary_sources({"args": ["--tokenizer", "t"]}, [], surface)
    assert active == ["--tokenizer"] and gaps == ["SUP03_LAUNCH_ARG_FORMS_UNAVAILABLE"]


def test_sup03_secondary_sources_fold_spellings_and_keep_argument_files_open():
    surface = {"source_reviewed": True, "args": [], "env": [], "secondary_args": ["--tokenizer", "--hf-config-path"],
               "secondary_env": [], "arg_forms": FORMS}
    active, gaps = rules.secondary_sources({"args": ["/models", "--hf_config_path", "/c", "--port", "1"]}, [], surface)
    assert active == ["--hf-config-path"] and gaps == []
    active, gaps = rules.secondary_sources({"args": ["/models", "--config", "/x.yaml"]}, [], surface)
    assert active == [] and gaps == ["SUP03_LAUNCH_ARG_FORM_UNRESOLVED"]
    active, gaps = rules.secondary_sources({"args": ["/models", "--tok", "/t"]}, [], surface)
    assert active == [] and gaps == ["SUP03_LAUNCH_ARG_FORM_UNRESOLVED"]
    # The declared overlay pair at the end is not this check's launch observation.
    active, gaps = rules.secondary_sources({"args": ["/models", "--middleware", "m"]}, ["--middleware", "m"], surface)
    assert active == [] and gaps == []


def test_shipped_rows_carry_valid_parser_forms_through_the_surface():
    from guard.adapters import code_selection_surface
    from guard.executors import launch_arg_forms
    for version in ("0.30.0", "0.31.0"):
        forms = launch_arg_forms.validate(code_selection_surface.arg_forms("vllm", version))
        assert forms is not None and forms["short_aliases"]["-sc"] == "--speculative-config"
        env = SimpleNamespace(engine=SimpleNamespace(name="vllm", version=version))
        value = scope.surface(env)
        assert value["arg_forms"] == forms and value["source_reviewed"] is False
        assert {key: value[key] for key in code_selection_surface.KEYS} == code_selection_surface.lookup("vllm", version)
    assert code_selection_surface.arg_forms("vllm", "9.9.9") is None
    assert code_selection_surface.arg_forms("sglang", "0.30.0") is None
