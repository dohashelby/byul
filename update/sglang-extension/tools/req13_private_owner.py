"""Connect the private trial Pods and worker callbacks to the sealed Guard run."""

import base64
import json
import re
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from functools import partial
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, monotonic_ns, sleep
from urllib.parse import urlsplit

from guard.models import Ref, canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes, strict_json
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from guard.store import Store
from guard_sglang.field_preparation import prepared_scope
from guard_sglang.native_c.response_gateway_headers import FIRST_NORMAL_SCOPES
from guard_sglang.req13_run import FIRST_NORMAL_RUN_SCOPES
from guard_sglang.req13_seoul import execute_req13_seoul
from guard_sglang.req13_seoul_owner import Req13SeoulDeployment

from prepare_req13_private_trial import NS, TRIAL, verify_network_inventory
from preview_req13_private_cluster import admission_matches, check as preview_cluster
from req13_private_target import build_target, inspect_installed_source, pod_binding, routes_for


_BASE = {"serving-engine": "978e4a473d66860162ebc5ab833b24c8f01a7fe64788c742015341c9f1cb88c2",
         "serving-gateway": "feb835013cc31e8817a290b63344fb3b66886b75c5d339dae39fd0bd6af90975"}


def _join_delivery_receipts(boundary, header, wire, *, first_normal_only=False):
    from guard_sglang.native_c.role_probe import read_probe_receipt

    if (header["schema"] != "guard-sglang-response-client-header-links/1"
            or header["collection_complete"] is not (not first_normal_only)
            or header["preparation_sha256"] != wire["preparation_sha256"]
            or sha256_hex(canonical_json(header["scope"])) != header["scope_sha256"]):
        raise ValueError("REQ13_DELIVERY_HEADER_SCOPE_UNVERIFIED")
    gateway_rows = [row for row in wire["rows"] if row["target"] == "gateway"]
    by_case = {row["case"]: row for row in gateway_rows}
    by_request = {row["request_id_sha256"]: row for row in boundary}
    joined = []
    seen = set()
    for link in header["rows"]:
        case, request_id = link["case"], link["request_header_sha256"]
        probe = read_probe_receipt(link["receipt_recording"], header["scope"])
        receipt = probe["receipt"]
        selected = by_case.get(case)
        delivery = by_request.get(request_id)
        if (case in seen or not probe["source_receipt_closed"] or receipt is None or receipt["header"] is None
                or receipt["logical_id_sha256"] != sha256_hex(case.encode())
                or sha256_hex(canonical_json(link["receipt_recording"])) != link["receipt_recording_sha256"]
                or receipt["header"]["request_id_origin"] != "RESPONSE_HEADER"
                or receipt["header"]["response_header_sha256"] != request_id
                or selected is None or delivery is None
                or link["request_fixture_sha256"] != selected["request_fixture_sha256"]
                or selected["runner_complete_claim"] is not True
                or receipt["header"]["status"] != link["outcome"] or link["outcome"] != selected["outcome"]
                or selected["outcome"] != delivery["status"]
                or selected["probe_body_utf8_sha256"] != delivery["delivered_sha256"]
                or selected["field_path_sha256"] != sorted(sha256_hex(path.encode())
                                                             for path in delivery["delivered_leaf_names"])):
            raise ValueError("REQ13_DELIVERY_PROBE_ORIGINAL_MISMATCH")
        seen.add(case)
        joined.append({"case": case, "request_id_sha256": request_id, "status": delivery["status"],
                       "delivered_sha256": delivery["delivered_sha256"]})
    if (not joined or len(joined) != len(gateway_rows) or len(joined) != len(boundary)
            or len({row["request_id_sha256"] for row in joined}) != len(joined)):
        raise ValueError("REQ13_DELIVERY_CASE_COVERAGE_UNVERIFIED")
    return joined


def _gateway_client_links(recording, links, wire):
    """Project already verified Gateway case links into the delivery join contract."""
    descriptor = recording["descriptor"]
    scope = descriptor["scope"]
    clients = {sha256_hex(canonical_json(raw)): raw for raw in recording["client_recordings"]}
    outcomes = {row["case"]: row["outcome"] for row in wire["rows"] if row["target"] == "gateway"}
    if (len(clients) != len(recording["client_recordings"])
            or links["scope_sha256"] != descriptor["scope_sha256"]
            or {row["case"] for row in links["rows"]} != set(outcomes)):
        raise ValueError("REQ13_DELIVERY_GATEWAY_CASE_LINKS_UNVERIFIED")
    return {"schema": "guard-sglang-response-client-header-links/1",
            "collection_complete": links["collection_complete"],
            "preparation_sha256": links["preparation_sha256"], "scope": scope,
            "scope_sha256": links["scope_sha256"], "rows": [
                {"case": row["case"], "request_header_sha256": row["request_sha256"],
                 "receipt_recording": clients[row["receipt_recording_sha256"]],
                 "receipt_recording_sha256": row["receipt_recording_sha256"],
                 "request_fixture_sha256": row["request_fixture_sha256"], "outcome": outcomes[row["case"]]}
                for row in links["rows"]]}


def _observer_auth_inputs(credential):
    raw = credential.verifier["data"]["auth.json"].encode("utf-8")
    approved = strict_json(raw, limit=65536)
    if (approved["auth_ref"] != credential.reference or credential.verifier["immutable"] is not True
            or credential.verifier["metadata"]["name"] != credential.reference
            or approved["route_roles"].get("POST /v1/chat/completions") != ["inference"]
            or len(approved["principals"]) != 1):
        raise ValueError("REQ13_PRIVATE_GATEWAY_OBSERVER_AUTH_UNVERIFIED")
    principal, = approved["principals"]
    if (principal["principal_id"] != credential.reference.removesuffix("-auth") + "-inference"
            or principal["roles"] != ["inference"] or principal.get("disabled", False) is not False):
        raise ValueError("REQ13_PRIVATE_GATEWAY_OBSERVER_AUTH_UNVERIFIED")
    return {"approved_auth_config_sha256": sha256_hex(raw), "subjects": {"general": {
        "principal_sha256": sha256_hex(principal["principal_id"].encode()), "roles": ["inference"],
    }}}


class PrivateTrial(Req13SeoulDeployment):
    """Create only release-scoped resources and unwind them around the existing owner."""
    def __init__(self, *, store_path, trial, credential, start_feed, open_gateway=None, **owner):
        if open_gateway is not None and not callable(open_gateway):
            raise ValueError("REQ13_PRIVATE_GATEWAY_OBSERVER_REQUIRED")
        self.store = Store.read_only(store_path)
        self.trial = trial
        self.credential = credential
        self.start_feed = start_feed
        self.open_gateway = open_gateway
        self._observer_auth = ({side: _observer_auth_inputs(value) for side, value in credential.items()}
                               if open_gateway is not None else {})
        self._observed_gateway_routes = {}
        self._gateway_observer_originals = {}
        self._timing_origin_ns = monotonic_ns()
        self._release_timing = {}
        self._boundary_gateway = None
        self._boundary_originals = {}
        super().__init__(prepare_target=self._prepare_private_target, **owner)

    def _capture_boundary_audit(self, side):
        binding = self._boundary_gateway
        selected = self.trial[side]
        if "boundary_configmap" not in selected:
            return
        if binding is None:
            raise ValueError("REQ13_DELIVERY_BOUNDARY_GATEWAY_MISSING")
        def verify_gateway(stage):
            current = self._call(["get", "pod", binding["pod"], "-o", "json"])
            metadata = current["metadata"]
            status = [row for row in current["status"].get("containerStatuses", ())
                      if row.get("name") == "gateway"]
            pod_uid_matches = metadata["uid"] == binding["pod_uid"]
            changed = []
            if not pod_uid_matches:
                changed.append("pod_uid")
            if metadata.get("deletionTimestamp") is not None:
                changed.append("pod_deleting")
            if len(status) != 1:
                changed.append("gateway_container_status")
            else:
                container = status[0]
                running = container.get("state", {}).get("running") or {}
                observed = {"container_id": container.get("containerID"), "image_id": container.get("imageID"),
                            "restart_count": container.get("restartCount"), "started_at": running.get("startedAt")}
                changed.extend(field for field, actual in observed.items() if actual != binding[field])
            if changed:
                self._preserve_gateway_generation_failure(side, binding, stage, changed, pod_uid_matches)
                raise ValueError("REQ13_DELIVERY_BOUNDARY_GATEWAY_CHANGED")

        verify_gateway("before_audit_read")
        server, = [c for c in selected["gateway"]["spec"]["containers"] if c["name"] == "gateway"]
        args = server["args"]
        if args.count("--data-dir") != 1 or args[args.index("--data-dir") + 1] != "/srv/serving/runtime/data":
            raise ValueError("REQ13_DELIVERY_BOUNDARY_DATA_DIR_CHANGED")
        result = self.runner(
            ["kubectl", "--context=" + self.context, "--namespace=" + NS, "exec",
             binding["pod"], "--container=gateway", "--", "cat",
             "/srv/serving/runtime/data/req13-delivery-boundary.jsonl"],
            timeout=20, env_extra={}, max_stdout_bytes=128 * 1024,
            max_stderr_bytes=4096, input_bytes=None,
        )
        if result["returncode"] != 0 or result["capture"]["complete"] is not True:
            raise ValueError("REQ13_DELIVERY_BOUNDARY_AUDIT_MISSING")
        verify_gateway("after_audit_read")
        raw = result["stdout_bytes"]
        lines = raw.splitlines()
        if not 0 < len(lines) <= 128:
            raise ValueError("REQ13_DELIVERY_BOUNDARY_AUDIT_COUNT_INVALID")
        path_pattern = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}(?:\[\])?(?:\.[A-Za-z_][A-Za-z0-9_]{0,63}(?:\[\])?)*")
        digest_fields = {"request_id_sha256", "source_sha256", "delivered_sha256"}
        path_fields = {"source_leaf_names", "delivered_leaf_names", "removed_leaf_names"}
        receipt_fields = digest_fields | path_fields | {"schema", "status", "values_logged"}
        seen = set()
        records = []
        for line in lines:
            record = json.loads(line)
            if (type(record) is not dict or set(record) != receipt_fields
                    or record.get("schema") != "guard-sglang-req13-delivery-boundary/1"
                    or record.get("values_logged") is not False
                    or type(record["status"]) is not int or not 100 <= record["status"] <= 599
                    or any(type(record[key]) is not str or not re.fullmatch(r"[a-f0-9]{64}", record[key])
                           for key in digest_fields)
                    or any(type(record[key]) is not list or any(
                        type(path) is not str or not path_pattern.fullmatch(path) for path in record[key])
                           for key in path_fields)
                    or record["request_id_sha256"] in seen):
                raise ValueError("REQ13_DELIVERY_BOUNDARY_AUDIT_INVALID")
            seen.add(record["request_id_sha256"])
            records.append(record)
        self.preserve(side=side, kind="req13-delivery-boundary", raw=raw)
        self._boundary_originals[side] = (sha256_hex(raw), records)

    def _preserve_gateway_generation_failure(self, side, binding, stage, changed, pod_uid_matches):
        record = {"schema": "guard-sglang-req13-gateway-generation-failure/1", "stage": stage,
                  "changed_fields": changed, "source_failure": None}
        if pod_uid_matches:
            try:
                record["source_failure"] = self._read_gateway_startup_failure(binding["pod"], binding["pod_uid"])
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                record["source_diagnostic_incomplete"] = True
        try:
            self.preserve(side=side, kind="req13-gateway-generation-failure", raw=canonical_json(record))
        except OSError:
            pass  # Keep the generation failure if its diagnostic cannot be written.

    def review_boundary(self, result):
        from guard_sglang.native_c.field_originals import _original, _reader_for_report, _report_graph
        from guard_sglang.native_c.response_header_execution import ARTIFACT as HEADER
        from guard_sglang.native_c.response_wire import ARTIFACT as WIRE
        from guard_sglang.native_c.response_wire_report import review_response_wire_report

        report_ref = Ref.model_validate(result["report"])
        report, plan, _ = _report_graph(self.store, report_ref)
        first_normal_only = result.get("request_scope") in FIRST_NORMAL_RUN_SCOPES
        for item in result["evidence"]:
            reference = Ref.model_validate(item)
            evidence = _reader_for_report(self.store, report, plan, reference)
            side = evidence.side.value
            if "boundary_configmap" not in self.trial[side]:
                continue
            summary = {"state": "EVIDENCE_INCOMPLETE", "evidence_ref": item,
                       "report_ref": report_ref.model_dump(mode="json"), "whole_check_verified": False}
            stage = "gateway_delivery_original"
            try:
                boundary_sha, boundary = self._boundary_originals[side]
                stage = "probe_response_original"
                verified = review_response_wire_report(self.store, report_ref, reference)
                if not verified["wire_cases_correlated_to_original_samples"]:
                    raise ValueError("REQ13_DELIVERY_WIRE_ORIGINALS_UNVERIFIED")
                wire_raw, wire_ref = _original(self.store, evidence, WIRE, 256 * 1024)
                wire = strict_json(wire_raw, limit=256 * 1024)
                if self.open_gateway is None:
                    header_raw, header_ref = _original(self.store, evidence, HEADER, 256 * 1024)
                    header = strict_json(header_raw, limit=256 * 1024)
                    summary["header_sha256"] = header_ref.sha256
                else:
                    stage = "gateway_decision_and_original_socket"
                    header, inputs = self._read_gateway_delivery_inputs(report_ref, reference, evidence, side, wire,
                                                                         first_normal_only=first_normal_only)
                    summary.update(inputs)
                stage = "gateway_and_probe_delivery_join"
                matched = _join_delivery_receipts(boundary, header, wire, first_normal_only=first_normal_only)
                summary.update(state="DELIVERY_MATCHED", boundary_sha256=boundary_sha, cases=matched,
                               wire_sha256=wire_ref.sha256)
                if first_normal_only:
                    stage = "sglang_native_request_join"
                    native = result.get("startup_supplements", {}).get(side, {}).get("native_review", {})
                    cases = native.get("cases", [])
                    if (len(matched) != 1 or matched[0]["case"] != "normal" or matched[0]["status"] != 200
                            or len(cases) != 1 or native.get("gaps") != []
                            or cases[0]["pair_state"] != "UNIQUE_RETURNED_HEADER_AND_NATIVE_ID"
                            or cases[0]["case"] != "normal" or cases[0]["target"] != "gateway"
                            or cases[0]["native_handler_conversion_builder_complete"] is not True):
                        raise ValueError("REQ13_DELIVERY_FIRST_NORMAL_NATIVE_UNVERIFIED")
                    summary.update(state="FIRST_NORMAL_CHAIN_VERIFIED", native_original_sha256=native["native_original_sha256"])
            except (KeyError, OSError, TypeError, ValueError) as error:
                summary.update(state="EVIDENCE_INCOMPLETE", first_missing_stage=stage)
                summary["reason"] = (str(error) if isinstance(error, ValueError) and
                                     str(error).startswith("REQ13_DELIVERY_") else type(error).__name__)
            self.preserve(side=side, kind="req13-delivery-boundary-review", raw=canonical_json(summary))

    def _read_gateway_delivery_inputs(self, report_ref, reference, evidence, side, wire, *, first_normal_only=False):
        from guard_sglang.native_c.field_originals import _original
        from guard_sglang.native_c.response_gateway_collection import review_collected_response_gateway_report
        from guard_sglang.native_c.response_gateway_execution import ARTIFACT, AUTH, review_response_gateway_execution_report

        auth_raw, auth_ref = _original(self.store, evidence, AUTH, 4 * 1024**2)
        links_raw, links_ref = _original(self.store, evidence, ARTIFACT, 256 * 1024)
        auth = strict_json(auth_raw, limit=4 * 1024**2)
        links = strict_json(links_raw, limit=256 * 1024)
        route = self._observed_gateway_routes[side]
        if first_normal_only:
            verified = review_collected_response_gateway_report(self.store, report_ref, reference, route_target=route)
            version = self.store.resolve(evidence.environment).engine.version
            if (version not in FIRST_NORMAL_SCOPES or len(wire["rows"]) != 1 or len(links["rows"]) != 1
                    or auth["descriptor"].get("request_scope") != FIRST_NORMAL_SCOPES[version]
                    or links.get("schema") != "guard-sglang-response-gateway-case-links/1"
                    or links.get("metadata_failures") != 0 or links.get("collection_complete") is not False
                    or links.get("preparation_sha256") != auth["descriptor"]["response_preparation_sha256"]
                    or wire["rows"][0]["case"] != "normal" or wire["rows"][0]["target"] != "gateway"
                    or links["rows"][0]["probe_body_utf8_sha256"] != wire["rows"][0]["probe_body_utf8_sha256"]):
                raise ValueError("REQ13_DELIVERY_FIRST_NORMAL_SCOPE_UNVERIFIED")
            header = _gateway_client_links(auth, links, wire)
        else:
            verified = review_response_gateway_execution_report(self.store, report_ref, reference, route_target=route)
            if verified["same_response_body_case_and_header_originals_verified"] is not True:
                raise ValueError("REQ13_DELIVERY_GATEWAY_CASE_LINKS_UNVERIFIED")
            header = _gateway_client_links(auth, links, wire)
        wrapper = self._verify_gateway_wrapper(side, evidence, auth, verified["gateway_join"], header)
        return header, {"gateway_auth_sha256": auth_ref.sha256, "gateway_case_links_sha256": links_ref.sha256,
                        **wrapper}

    def _preserve_observer(self, *, side, kind, raw):
        originals = self._gateway_observer_originals.setdefault(side, {})
        if kind in originals:
            raise ValueError("REQ13_DELIVERY_GATEWAY_ORIGINAL_REUSED")
        self.preserve(side=side, kind=kind, raw=raw)
        originals[kind] = raw

    def _verify_gateway_wrapper(self, side, evidence, auth, joined, header):
        from guard_sglang import req13_gateway_entry
        from guard_sglang.native_c.gateway_wrapper_review import read_wrapper_origin
        from guard_sglang.native_c.role_probe import read_probe_receipt

        originals = self._gateway_observer_originals[side]
        companion = originals["req13-gateway-wrapper-original"]
        native = base64.b64decode(auth["gateway_original_b64"], validate=True)
        prep = strict_json(base64.b64decode(auth["gateway_preparation_b64"], validate=True), limit=256 * 1024)
        closed = strict_json(originals["req13-gateway-closed-original"], limit=128 * 1024)
        if closed["native_sha256"] != sha256_hex(native) or closed["companion_sha256"] != sha256_hex(companion):
            raise ValueError("REQ13_DELIVERY_GATEWAY_WRAPPER_ORIGINAL_CHANGED")
        environment = self.store.resolve(evidence.environment)
        policy = self.store.resolve(self.store.resolve(evidence.plan).inputs.policy)
        reviewed = read_wrapper_origin(companion, native, prep, env=environment, policy=policy,
                                       wrapper_raw=Path(req13_gateway_entry.__file__).read_bytes())
        pairs = {row["request_sha256"]: row for row in reviewed["pairs"]}
        gates = {row["case"]: row for row in joined["bindings"]}
        if (not reviewed["all_recorded_pairs_correlated"] or len(pairs) != len(reviewed["pairs"])
                or len(gates) != len(header["rows"]) or len(pairs) != len(gates)):
            raise ValueError("REQ13_DELIVERY_GATEWAY_WRAPPER_COVERAGE_UNVERIFIED")
        route = urlsplit(self._observed_gateway_routes[side]["gateway"]["url"])
        if route.scheme != "http" or route.port != 9080:
            raise ValueError("REQ13_DELIVERY_GATEWAY_PRIVATE_ROUTE_UNVERIFIED")
        # The dedicated private ingress terminates the probe socket and opens
        # another socket to Runtime. Verify both pinned endpoints independently.
        probe_endpoint = sha256_hex(canonical_json({"address": str(ip_address(route.hostname)), "port": route.port}))
        gateway_endpoint = sha256_hex(canonical_json({"address": "127.0.0.1", "port": 8080}))
        for row in header["rows"]:
            request_sha = row["request_header_sha256"]
            pair = pairs[request_sha]
            gate = gates[row["case"]]
            receipt = read_probe_receipt(row["receipt_recording"], header["scope"])["receipt"]
            if (gate["request_sha256"] != request_sha or not gate["distinct_process_context"]
                    or not gate["approved_subject_input_matches"]
                    or pair["native_decision"] != gate["source_gate_decision"]
                    or receipt["header"]["peer_endpoint_sha256"] != probe_endpoint
                    or pair["local_endpoint_sha256"] != gateway_endpoint
                    or receipt["header"]["channel_kind"] != "TCP" or pair["connection_kind"] != "TCP"):
                raise ValueError("REQ13_DELIVERY_GATEWAY_WRAPPER_SOCKET_UNVERIFIED")
        return {"gateway_wrapper_original_sha256": sha256_hex(companion), "gateway_native_original_sha256": sha256_hex(native),
                "gateway_wrapper_and_probe_private_endpoints_verified": True}

    def _create(self, document, cleanup):
        resource = {"ConfigMap": "configmap", "NetworkPolicy": "networkpolicy", "Pod": "pod"}[document["kind"]]
        name = document["metadata"]["name"]
        response = self._call(["create", "-f", "-", "-o", "json"], value=document)
        uid = response["metadata"]["uid"]
        cleanup.callback(self._delete, resource, name, uid)
        if response["metadata"]["name"] != name or response["metadata"]["namespace"] != NS:
            raise ValueError("REQ13_PRIVATE_RESOURCE_IDENTITY_CHANGED")
        return response

    def _delete(self, resource, name, uid):
        plural = {"pod": "pods", "networkpolicy": "networkpolicies", "configmap": "configmaps"}[resource]
        if not self._resource_present(plural, name, uid):
            return
        api = "/apis/networking.k8s.io/v1" if resource == "networkpolicy" else "/api/v1"
        self._call(["delete", "--raw", f"{api}/namespaces/{NS}/{plural}/{name}", "-f", "-"],
                   value={"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":uid}})
        deadline = monotonic() + 120
        while self._resource_present(plural, name, uid):
            if monotonic() >= deadline:
                raise ValueError("REQ13_PRIVATE_CLEANUP_TIMEOUT")
            sleep(0.5)

    def _resource_present(self, plural, name, uid):
        items = self._call(["get", plural, "--field-selector=metadata.name=" + name, "-o", "json"])["items"]
        if not items:
            return False
        if len(items) != 1 or items[0]["metadata"]["uid"] != uid:
            raise ValueError("REQ13_PRIVATE_CLEANUP_RESOURCE_REPLACED")
        return True

    def _pod_ready(self, document, uid, namespace, role, run, container, *, side):
        name = document["metadata"]["name"]
        observer_startup = role == "gateway" and self.open_gateway is not None
        wait_seconds = 180 if observer_startup else 120
        try:
            self._call(["wait", "pod/" + name, "--for=condition=Ready", f"--timeout={wait_seconds}s", "-o", "json"],
                       timeout=wait_seconds + 5)
        except (OSError, RuntimeError, ValueError):
            self._preserve_pod_ready_failure(side, role, name, uid)
            raise
        current = self._call(["get", "pod", name, "-o", "json"])
        if current["metadata"]["uid"] != uid:
            raise ValueError("REQ13_PRIVATE_POD_REPLACED")
        return pod_binding(document, current, namespace, role=role, run=run,
                           trial=document["metadata"]["labels"][TRIAL], container=container)

    def _preserve_pod_ready_failure(self, side, role, name, uid):
        def token(value):
            return value if type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value) else None

        record = {"schema": "guard-sglang-req13-pod-ready-failure/1", "role": role,
                  "pod": name, "pod_uid_sha256": sha256_hex(uid.encode()), "identity": "unavailable"}
        try:
            pod = self._call(["get", "pod", name, "-o", "json"])
            metadata = pod["metadata"]
            record["identity"] = "changed"
            if metadata["name"] == name and metadata["namespace"] == NS and metadata["uid"] == uid:
                status = pod.get("status", {})
                record.update(identity="matched", phase=token(status.get("phase")),
                              reason=token(status.get("reason")),
                              conditions=[{key: token(row.get(key)) for key in ("type", "status", "reason")}
                                          for row in status.get("conditions", [])[:12]])
                containers = []
                for group in ("initContainerStatuses", "containerStatuses"):
                    for row in status.get(group, [])[:12]:
                        state = row.get("state", {})
                        current = next((key for key in ("waiting", "running", "terminated") if key in state), None)
                        details = state[current] if current else {}
                        containers.append({"group": group, "name": token(row.get("name")), "state": current,
                                           "reason": token(details.get("reason")),
                                           "exit_code": details.get("exitCode") if type(details.get("exitCode")) is int else None,
                                           "restarts": row.get("restartCount") if type(row.get("restartCount")) is int else None})
                record["containers"] = containers
                events = self._call(["get", "events", "--field-selector=involvedObject.uid=" + uid, "-o", "json"])
                record["event_reasons"] = sorted({reason for event in events["items"][:64]
                                                  if event.get("involvedObject", {}).get("uid") == uid
                                                  and (reason := token(event.get("reason")))})
                if role == "gateway":
                    record["startup"] = self._read_gateway_startup_failure(name, uid)
        except (KeyError, OSError, RuntimeError, TypeError, ValueError):
            record["diagnostic_incomplete"] = True
        try:
            self.preserve(side=side, kind=f"req13-{role}-pod-ready-failure", raw=canonical_json(record))
        except OSError:
            pass  # A failed diagnostic write must not replace the original wait error.

    def _read_gateway_startup_failure(self, name, uid):
        from guard_sglang.req13_gateway_observer_entry import FAILURE_CODE, STARTUP_LOG, STARTUP_PHASES

        response = self.runner(["kubectl", "--context=" + self.context, "--namespace=" + NS, "logs", "pod/" + name,
                                "-c", "gateway", "--tail=24", "--limit-bytes=8192"], timeout=15, env_extra={},
                               max_stdout_bytes=8192, max_stderr_bytes=4096, input_bytes=None)
        if response["returncode"] or not response["capture"].get("complete"):
            return None
        latest = self._call(["get", "pod", name, "-o", "json"])
        if latest["metadata"]["uid"] != uid:
            return None
        prefix = STARTUP_LOG.encode()
        for line in reversed(response["stdout_bytes"].splitlines()):
            if not line.startswith(prefix):
                continue
            row = strict_json(line[len(prefix):], limit=512)
            if (type(row) is dict and set(row) == {"phase", "error_type", "source_code"}
                    and row["phase"] in STARTUP_PHASES and type(row["error_type"]) is str
                    and re.fullmatch(r"[A-Za-z]{1,64}(?:Error|Exception)", row["error_type"])
                    and (row["source_code"] is None or type(row["source_code"]) is str
                         and FAILURE_CODE.fullmatch(row["source_code"]))):
                return row
        return None

    @contextmanager
    def activate(self, *, side, plan_ref, attempt_id, deployment, assets, preparation):
        label = side.value
        timing = {"selection_started_ms": self._elapsed_ms()}
        self._release_timing[label] = timing
        selected = self.trial[label]
        namespace = self._namespace()
        verify_network_inventory(self._call(["get", "networkpolicies", "-o", "json"]),
                                 self._call(["get", "services", "-o", "json"]), selected)
        prior = {name: sha256_hex(canonical_json(self._deployment(role)["spec"]))
                 for role, name in (("engine", "serving-engine"), ("gateway", "serving-gateway"))}
        if prior != _BASE:
            raise ValueError("REQ13_PRIVATE_SHARED_DEPLOYMENT_CHANGED")
        run = self.seeds[label]["kubernetes"]["run_id"]
        with ExitStack() as cleanup:
            cleanup.callback(self._verify_shared_and_private_restored, label, selected, prior)
            self._create(self.credential[label].verifier, cleanup)
            if "boundary_configmap" in selected:
                self._create(selected["boundary_configmap"], cleanup)
            for document in selected["policies"]:
                self._create(document, cleanup)
            probe = selected["probe"]
            probe_resource = self._create(probe, cleanup)
            self.seeds[label]["kubernetes"]["probe"] = self._pod_ready(
                probe, probe_resource["metadata"]["uid"], namespace, "probe", run, "probe", side=label,
            )
            # The parent owns exact engine spec replacement/restoration.
            self.active = (selected, namespace, cleanup)
            try:
                with super().activate(side=side, plan_ref=plan_ref, attempt_id=attempt_id, deployment=deployment,
                                      assets=assets, preparation=preparation) as chosen:
                    timing["target_ready_ms"] = self._elapsed_ms()
                    try:
                        yield chosen
                    except BaseException:
                        try:
                            self._capture_boundary_audit(label)
                        except Exception as error:
                            self.preserve(side=label, kind="req13-delivery-boundary-gap",
                                          raw=canonical_json({"error_type": type(error).__name__}))
                        raise
                    else:
                        timing["guard_capture_finished_ms"] = self._elapsed_ms()
                        self._capture_boundary_audit(label)
                        if "boundary_configmap" in selected:
                            timing["delivery_original_read_ms"] = self._elapsed_ms()
            finally:
                self.active = None
                self._boundary_gateway = None

    def _elapsed_ms(self):
        return (monotonic_ns() - self._timing_origin_ns) // 1_000_000

    def _verify_shared_and_private_restored(self, side, selected, prior):
        current = {name: sha256_hex(canonical_json(self._deployment(role)["spec"]))
                   for role, name in (("engine", "serving-engine"), ("gateway", "serving-gateway"))}
        chosen = selected["gateway"]["metadata"]["labels"][TRIAL]
        remaining = self._call(["get", "pods", "--selector=" + TRIAL + "=" + chosen, "-o", "json"])["items"]
        policies = {item["metadata"]["name"] for item in self._call(["get", "networkpolicies", "-o", "json"])["items"]}
        map_names = {self.credential[side].reference}
        if "boundary_configmap" in selected:
            map_names.add(selected["boundary_configmap"]["metadata"]["name"])
        maps = [item for item in self._call(["get", "configmaps", "-o", "json"])["items"]
                if item["metadata"]["name"] in map_names]
        if (current != prior or remaining or policies.intersection(p["metadata"]["name"] for p in selected["policies"])
                or maps):
            raise ValueError("REQ13_PRIVATE_RESTORATION_UNVERIFIED")
        timing = {**self._release_timing[side], "restoration_verified_ms": self._elapsed_ms()}
        self.preserve(side=side, kind="req13-private-restoration", raw=canonical_json({
            "spec_sha256": current, "private_pods": 0, "private_policies": 0, "private_auth_maps": 0,
            "controller_monotonic_offsets_ms": timing,
        }))

    def _prepare_private_target(self, *, side, plan_ref, attempt_id, target, preparation, runner):
        selected, namespace, cleanup = self.active
        label = side.value
        run = target["kubernetes"]["run_id"]
        _, _, env = prepared_scope(self.store, plan_ref, label, ("REQ-13",), supported=("REQ-13",))
        source = inspect_installed_source(
            env, target, preparation, runner=runner,
            preserve_diagnostic=lambda raw: self.preserve(side=label, kind="req13-source-inspection", raw=raw),
        )
        cleanup.enter_context(self.start_feed(side=label, binding=deepcopy(target["kubernetes"]["engine"]),
                                              run=run, preparation=preparation["site"]))
        bindings = {}
        for name, role, container in (("gateway", "gateway", "gateway"), ("external_probe", "external", "probe"),
                                      ("control_probe", "control", "probe")):
            document = selected[name]
            created = self._create(document, cleanup)
            bindings[name] = self._pod_ready(document, created["metadata"]["uid"], namespace, role, run, container,
                                             side=label)
        self._boundary_gateway = bindings["gateway"]
        self._verify_private_network(env, target, bindings)
        directory = Path(cleanup.enter_context(TemporaryDirectory(prefix="req13-private-target-")))

        def preserve(snapshot):
            data = {**snapshot, "raw_stdout": snapshot["raw_stdout"].decode("utf-8")}
            self.preserve(side=label, kind="req13-selected-source-original", raw=canonical_json(data))

        opener = None
        if self.open_gateway is not None:
            opener = partial(self.open_gateway, side=label, gateway=deepcopy(bindings["gateway"]),
                             external=deepcopy(bindings["external_probe"]),
                             approved_auth=deepcopy(self._observer_auth[label]), runner=runner,
                             preserve=self._preserve_observer)
        selected_target = build_target(
            env, target, bindings["gateway"], bindings["external_probe"],
            source=source, workdir=directory, preserve_source=preserve, runner=runner, open_gateway=opener,
            preserve_diagnostic=lambda raw: self.preserve(side=label, kind="req13-execution-diagnostic", raw=raw),
        )
        if opener is not None:
            route_path = Path(selected_target.upstream["route_target"])
            route_raw = route_path.read_bytes()
            self._observed_gateway_routes[label] = strict_json(route_raw, limit=262144)
            self.preserve(side=label, kind="req13-gateway-route-original", raw=route_raw)
        return selected_target

    def _verify_private_network(self, env, target, bindings):
        gateway = bindings["gateway"]
        url = f"http://{gateway['pod_ip']}:9080"
        trials = (("external_probe", "connected"), ("control_probe", "timeout"))
        observations = []
        for name, expected in trials:
            route = KubernetesRoutesHTTP(routes_for(target, gateway, bindings[name]), env, runner=self.runner)
            reply, = route("kubernetes-external-probe", [
                {"id": "req13-private-" + name, "method": "TCP", "url": url, "mode": "tcp"},
            ], 4)
            observations.append({"role": name, "result": reply["outcome"], "verified": reply["outcome"] == expected})
        self.preserve(side="candidate" if env.engine.version == "0.5.23" else "baseline",
                      kind="req13-private-network", raw=canonical_json(observations))
        if not all(value["verified"] for value in observations):
            raise ValueError("REQ13_PRIVATE_NETWORK_EFFECT_UNVERIFIED")


def run_private_trial(store_path, plan_ref, *, attempt_id, workloads_root, observations_root,
                      approved_manifest_sha256, prepared_root, prepared_sha256, documents, credentials,
                      context, namespace_uid, seeds, stage_node, start_feed, preserve, runner=capture_pipes,
                      open_gateway=None, first_normal_only=False, first_normal_both=False):
    """Require the two sealed local objects and server admission before starting Guard."""
    result = preview_cluster(prepared_root, prepared_sha256)
    if (result["cilium_policy_count"] != 0 or result["sides"].keys() != documents.keys() or any(
            not admission_matches(documents[label], side["admission"]) or side["kubernetes_policy_overlap"]
            for label, side in result["sides"].items())):
        raise ValueError("REQ13_PRIVATE_ADMISSION_OR_ISOLATION_UNVERIFIED")
    for side in ("candidate", "baseline"):
        if (prepared_root.joinpath(side + ".json").read_bytes() != canonical_json(documents[side])
                or credentials[side].reference
                != documents[side]["gateway"]["metadata"]["name"].removesuffix("-gateway") + "-auth"):
            raise ValueError("REQ13_PRIVATE_TRIAL_INPUT_CHANGED")
    selected_credential = credentials["candidate"]
    if credentials["baseline"].token != selected_credential.token:
        raise ValueError("REQ13_PRIVATE_TRIAL_KEY_CHANGED")
    owner = PrivateTrial(store_path=store_path, trial=documents, credential=credentials, start_feed=start_feed,
                         open_gateway=open_gateway, context=context, namespace_uid=namespace_uid, seeds=seeds, stage_node=stage_node,
                         preserve=preserve, runner=runner)
    run_result = execute_req13_seoul(
        store_path, plan_ref, attempt_id=attempt_id, workloads_root=workloads_root,
        observations_root=observations_root, approved_manifest_sha256=approved_manifest_sha256,
        credential_ref=selected_credential.reference,
        resolve_credential=lambda ref: selected_credential.token if ref == selected_credential.reference else None,
        activate=owner.activate, first_normal_only=first_normal_only, first_normal_both=first_normal_both,
    )
    if any("boundary_configmap" in selected for selected in documents.values()):
        owner.review_boundary(run_result)
    return run_result
