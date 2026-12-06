"""Issue REQ-08 typed verdict inputs from selected, bound, independent originals."""

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from .native_a.sglang_reuse_a_field_inputs import source_release
from .native_a.sglang_reuse_a_field_review import GATEWAY_CATALOG_SHA256, _expected, _parse
from .native_a.sglang_reuse_a_input_collection import project_input_capture
from .native_a.sglang_reuse_a_input_sources import release as input_release
from .native_a.sglang_reuse_a_live_target import from_startup_confirmation, target_sequence_matches
from .native_a.sglang_reuse_a_reused_executor import (
    SglangReuseANormalInputCapture, SglangReuseAReusedPathCapture, reused_field_paths,
)
from .native_b.inventory import _source_subset_contract
from .native_b.supply import release as supply_release
from .req08_gateway_launch import target_reference_receipt


MODEL_SOURCE = "sglang/srt/models/qwen2_5_vl.py"
MODEL_MODULE = "sglang.srt.models.qwen2_5_vl"


def capture_req08_engine_sources(startup, version, preserve):
    """Read pinned serving and selected model sources from the actual owned engine Pod."""
    expected = {
        **input_release(version)["sources"], **source_release(version)["sources"],
        MODEL_SOURCE: supply_release(version)["sources"][MODEL_SOURCE],
    }
    recipe = _source_subset_contract(version, expected, "req08")
    transport = startup.transport
    engine = transport.binding["engine"]
    transport._verify(require_ready=False)
    try:
        packet = transport._call([
            "--namespace=" + engine["namespace"], "exec", engine["pod"],
            "--container=" + engine["container"], "--", "python3", "-I", "-S", "-c", recipe["reader_source"],
        ], cap=512 * 1024, budget=30)
    finally:
        transport._verify(require_ready=False)
    assessment = recipe["analyze"](packet)
    if assessment["source_groups"]["req08"]["source_bytes_match"] is not True:
        raise ValueError("SGLANG_REQ08_INSTALLED_ENGINE_SOURCE_CHANGED")
    receipt = {
        "schema": "guard-sglang-req08-current-engine-sources/1", "version": version,
        "target_sha256": transport.target_sha256, "reader_sha256": recipe["reader_source_sha256"],
        "inventory_sha256": sha256_hex(canonical_json(packet)), "source_pins": expected,
    }
    preserve("engine-source-inventory", canonical_json(packet))
    preserve("engine-source-receipt", canonical_json(receipt))
    return receipt


class Req08Qualification:
    """Separate the Gateway process witness, client results and sealed native writer observations."""

    def __init__(self, gateway, startup, observer, sources, preserve):
        self.gateway, self.startup, self.observer, self.sources, self.preserve = gateway, startup, observer, sources, preserve
        installed, original = gateway.installed()
        self.expected = _expected(installed["expected"])
        self.confirmation = installed["target_confirmation"]
        self.gateway_sha = sha256_hex(original)
        self.target_identity = from_startup_confirmation(
            canonical_json(installed["target"]), target_confirmation=self.confirmation,
            installation_receipt_sha256=self.gateway_sha,
            reference_verification_receipt_sha256=target_reference_receipt(installed, self.gateway_sha),
        )
        self.source_sha = sha256_hex(canonical_json(sources))
        if any(scope["source_manifest_sha256"] != self.source_sha for scope in observer["cohort_selection_scopes"].values()):
            raise ValueError("SGLANG_REQ08_SELECTED_SOURCE_CHANGED")
        self.preserve("gateway-installed", original)
        self.preserve("gateway-target-identity", canonical_json(self.target_identity.descriptor()))
        self.gateway_cases = {}
        self.native = None

    def qualify_gateway(self, *, case, client_receipt, journal_receipt, journal):
        _, original = self.gateway.installed()
        request_sha = journal_receipt.get("response_request_id_sha256")
        rows = _parse(journal)
        if (sha256_hex(original) != self.gateway_sha or client_receipt.get("response_id_sha256") != [request_sha]
                or client_receipt.get("case_id") != case.case_id or journal_receipt.get("case_id") != case.case_id
                or client_receipt.get("request_body_sha256") != case.body_sha256
                or client_receipt.get("target_sha256") != self.sources["target_sha256"]
                or journal_receipt.get("target_sha256") != self.sources["target_sha256"]
                or client_receipt.get("attempt_id") != journal_receipt.get("attempt_id")
                or journal_receipt.get("journal_sha256") != sha256_hex(journal)):
            return None
        if not target_sequence_matches(rows, self.expected["target_sha256"], live_target=self.target_identity):
            return None
        for row in rows:
            principal = row.get("auth", {}).get("principal_id")
            if (type(row.get("request_id")) is not str or sha256_hex(row["request_id"].encode()) != request_sha
                    or row.get("route") != f"{case.method} {case.path}"
                    or row.get("observation_session_id") != self.expected["observation_session_id"]
                    or row.get("policy", {}).get("sha256") != self.expected["runtime_policy_sha256"]
                    or row.get("auth", {}).get("state") != "authenticated" or type(principal) is not str
                    or sha256_hex(principal.encode()) != self.expected["principal_sha256"]):
                return None
        receipt = {
            "gateway_installed_sha256": self.gateway_sha, "case_binding_sha256": case.case_binding_sha256,
            "client_sha256": sha256_hex(canonical_json(client_receipt)),
            "independent_readback_sha256": sha256_hex(canonical_json(journal_receipt)),
            "gateway_original_sha256": sha256_hex(journal),
            "record_target_sha256": [sha256_hex(canonical_json(row["target"])) for row in rows],
            "loaded_target_confirmation_sha256": self.confirmation["configuration_sha256"],
        }
        result = sha256_hex(canonical_json(receipt))
        self.preserve("qualified-gateway-" + case.case_id, canonical_json(receipt))
        self.gateway_cases[case.case_id] = result
        return result

    def retain_native(self, original):
        packet = strict_json(original.packet, limit=12 * 1024**2)
        projection = project_input_capture(packet, prepared=self.observer, action="seal")
        self.preserve("native-sealed", original.packet)
        for name, raw in original.membership_wires.items():
            self.preserve("native-member-" + name, raw)
        self.native = (original, projection, packet)

    def verify_normal(self, *, candidates, original_reference, membership, field_capture, case_id,
                      case_binding_sha256, candidate_sha256, source_original_sha256):
        if (self.native is None or self.startup.verified_installation is None
                or self.gateway_cases.get(case_id) != field_capture.verification_receipt_sha256):
            return None
        original, projection, packet = self.native
        wire = original.membership_wires.get(case_id)
        scope = self.observer["cohort_selection_scopes"][case_id]
        if (wire is None or original_reference.get("input_packet_sha256") != sha256_hex(original.packet)
                or original_reference.get("membership_capture_sha256") != sha256_hex(wire)
                or not original_reference.get("gateway_native_identity_binding_sha256")
                or original_reference.get("case_id") != case_id
                or sha256_hex(canonical_json(original_reference)) != source_original_sha256
                or membership.get("original_capture_sha256") != sha256_hex(wire)
                or candidates["scope_sha256"] != sha256_hex(canonical_json(scope))):
            return None
        rows = [row for row in candidates["cases"] if row["case_id"] == case_id and row["candidate_sha256"] == candidate_sha256]
        if len(rows) != 1:
            return None
        supported = self.sources["source_pins"][MODEL_SOURCE]
        bound_processes = {
            row["sha256"]: row["context_before"] for row in packet["files"]
            if row["context_before"] is not None and row["context_before"] == row["context_after"]
            and row["same_executable_before"] is True and row["same_executable_after"] is True
        }
        if not projection["recordings"] or not any(
                code["module"] == MODEL_MODULE and code["source_sha256"] == supported["sha256"]
                and code["source_bytes"] == supported["size"]
                and bound_processes.get(code["runner_source_reference"]["recording_sha256"]) == code["process_context"]
                for code in rows[0]["python_code_candidates"]):
            return None
        receipt = {
            "case_binding_sha256": case_binding_sha256, "source_original_sha256": source_original_sha256,
            "candidate_sha256": candidate_sha256, "worker_install_sha256": self.startup.verified_installation[0],
            "source_manifest_sha256": self.source_sha, "gateway_process_sha256": self.gateway_sha,
        }
        self.preserve("qualified-native-" + case_id, canonical_json(receipt))
        return SglangReuseANormalInputCapture(
            self.observer["version"], case_binding_sha256, candidates["scope_sha256"], candidate_sha256,
            source_original_sha256, self.source_sha, self.expected["runtime_policy_sha256"],
            self.expected["principal_sha256"], sha256_hex(canonical_json(receipt)),
        )

    def verify_path(self, plan):
        if (self.startup.verified_installation is None or plan.fixture is None
                or plan.scope["gateway_source_sha256"] != GATEWAY_CATALOG_SHA256
                or plan.scope["source_manifest_sha256"] != self.source_sha or not self.gateway_cases):
            return None
        paths = sha256_hex(canonical_json(reused_field_paths(plan)))
        receipt = {"paths_sha256": paths, "gateway_installed_sha256": self.gateway_sha,
                   "native_installation_sha256": self.startup.verified_installation[0],
                   "tokenizer_source_receipt_sha256": plan.fixture.source_receipt_sha256}
        self.preserve("qualified-path", canonical_json(receipt))
        return SglangReuseAReusedPathCapture(
            plan.scope_sha, paths, GATEWAY_CATALOG_SHA256, self.source_sha,
            self.expected["runtime_policy_sha256"], self.expected["principal_sha256"],
            plan.fixture.response_sha256, plan.fixture.source_receipt_sha256, sha256_hex(canonical_json(receipt)),
        )
