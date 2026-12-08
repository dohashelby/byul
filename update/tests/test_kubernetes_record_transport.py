"""PLT-09: lab sender certificates and the Kubernetes sender over owned Pods (2026-12-01 decision)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.executors import record_transport
from guard.executors.kubernetes_api_transport import KubernetesAPITransportExecutor
from guard.executors.kubernetes_record_transport import KubernetesSender, declared_transport
from guard.models import DataOrigin, load_pack
from tests.builders import environment

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
CHECK = PACK.checks["PLT-09"]
NAMES = ["engine-collector", "collector-sink"]
VALUES = {"record_transport_segments": NAMES, "record_tls_required_segments": NAMES}
NS_UID = "11111111-1111-1111-1111-111111111111"


def binding(container, pod, uid_digit, ip):
    return {"namespace": "run-a", "namespace_uid": NS_UID, "pod": pod, "pod_uid": f"{uid_digit * 8}-{uid_digit * 4}-{uid_digit * 4}-{uid_digit * 4}-{uid_digit * 12}",
            "container": container, "container_id": "containerd://" + uid_digit * 64,
            "image": "docker.io/vllm/vllm-openai@sha256:" + "a" * 64, "image_id": "sha256:" + "b" * 64,
            "restart_count": 0, "node": "node-a", "pod_ip": ip, "started_at": "2026-12-01T00:00:00Z"}


ENGINE = binding("engine", "engine-0", "2", "10.0.0.2")
COLLECTOR = binding("collector", "collector-0", "3", "10.0.0.3")
SEGMENTS = [
    {"name": "engine-collector", "container": "engine", "host": "10.0.0.3", "port": 8443,
     "server_name": "collector.guard-lab", "wrong_server_name": "wrong.guard-lab", "ca_file": "/guard-record-transport/ca.pem",
     "client_cert": "/guard-record-transport/engine.pem", "client_key": "/guard-record-transport/engine-key.pem"},
    {"name": "collector-sink", "container": "collector", "host": "10.0.0.4", "port": 8444,
     "server_name": "sink.guard-lab", "wrong_server_name": "wrong.guard-lab", "ca_file": "/guard-record-transport/ca.pem",
     "client_cert": "/guard-record-transport/collector.pem", "client_key": "/guard-record-transport/collector-key.pem"},
]
TARGET = {"lab": False, "kubernetes": {"context": "owned", "engine": ENGINE},
          "record_transport": {"pods": {"collector": COLLECTOR}, "segments": SEGMENTS}}

DELIVERED = {"tcp": True, "tls": True, "version": "TLSv1.3", "delivered": True}
REFUSED_PEER = {"tcp": True, "tls": False, "reason": "peer_rejected"}
NO_SENDER = {"tcp": True, "tls": True, "version": "TLSv1.3", "delivered": False}


class Sender:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def exec_bounded(self, container, argv, *, timeout, max_bytes=None):
        self.calls.append((container, argv))
        raw = json.dumps(self.replies.pop(0)).encode()
        return SimpleNamespace(returncode=0, stdout_bytes=raw,
                               capture={"complete": True, "truncated": False, "timed_out": False})


def run(replies, segments=SEGMENTS):
    sender = Sender(replies)
    draft = record_transport.run(CHECK, environment(), VALUES, {"record_segments": segments}, docker=sender)
    return draft, sender


def test_declared_senders_deliver_and_anonymous_senders_are_refused():
    reply = {"expected": DELIVERED, "wrong": REFUSED_PEER, "anonymous": NO_SENDER}
    draft, sender = run([reply, reply])
    observations = {key: row.value for key, row in draft.observations.items()}
    assert observations["record_transport_sender_verified"] is True
    assert observations["record_transport_segments_tested"] == NAMES
    assert all(row["sender_state"] == "verified" and row["record_delivered"] for row in observations["record_transport_trials"])
    assert draft.normal_control.succeeded is True and draft.status.value == "COMPLETED"
    # Each run sends a fresh nonce and the declared certificate paths, never credential bytes.
    (_, first), (_, second) = sender.calls
    assert first[-3:-1] == [SEGMENTS[0]["client_cert"], SEGMENTS[0]["client_key"]] and first[-1] != second[-1]


def test_an_anonymous_sender_that_is_accepted_is_not_a_verified_sender():
    good = {"expected": DELIVERED, "wrong": REFUSED_PEER, "anonymous": NO_SENDER}
    open_receiver = {"expected": DELIVERED, "wrong": REFUSED_PEER, "anonymous": DELIVERED}
    draft, _ = run([good, open_receiver])
    trials = draft.observations["record_transport_trials"].value
    assert [row["sender_state"] for row in trials] == ["verified", "anonymous_accepted"]
    assert draft.observations["record_transport_sender_verified"].value is False


def test_undelivered_records_are_not_a_successful_normal_control():
    reply = {"expected": NO_SENDER, "wrong": REFUSED_PEER, "anonymous": NO_SENDER}
    draft, _ = run([reply, reply])
    assert draft.normal_control.succeeded is False
    assert draft.observations["record_transport_sender_verified"].value is False


def test_segments_without_sender_certificates_keep_the_handshake_only_meaning():
    bare = [{key: value for key, value in row.items() if key not in {"client_cert", "client_key"}} for row in SEGMENTS]
    reply = {"expected": {"tcp": True, "tls": True, "version": "TLSv1.3"}, "wrong": REFUSED_PEER}
    draft, _ = run([reply, reply], bare)
    assert draft.observations["record_transport_sender_verified"].value is False
    assert draft.normal_control.succeeded is None
    assert "sender_state" not in draft.observations["record_transport_trials"].value[0]


def test_both_releases_compare_with_new_receiver_addresses_but_not_with_a_changed_plan():
    reply = {"expected": DELIVERED, "wrong": REFUSED_PEER, "anonymous": NO_SENDER}
    baseline, _ = run([reply, reply])
    moved = [{**row, "host": "10.9.9." + str(i)} for i, row in enumerate(SEGMENTS)]
    candidate, _ = run([reply, reply], moved)
    assert baseline.comparability == candidate.comparability
    assert baseline.comparability.fixture_sha256 and baseline.comparability.gpu == environment().runtime.gpu_model
    other_port = [{**SEGMENTS[0], "port": 9443}, SEGMENTS[1]]
    changed, _ = run([reply, reply], other_port)
    assert changed.comparability.fixture_sha256 != baseline.comparability.fixture_sha256


def test_an_unavailable_segment_leaves_the_run_incomparable():
    class Broken(Sender):
        def exec_bounded(self, container, argv, *, timeout, max_bytes=None):
            raise OSError("exec failed")

    draft = record_transport.run(CHECK, environment(), VALUES, {"record_segments": SEGMENTS}, docker=Broken([]))
    assert draft.status.value == "ABORTED" and draft.comparability.fixture_sha256 is None


def test_half_declared_sender_certificate_is_refused_before_any_probe():
    broken = [{**SEGMENTS[0], "client_key": None}, SEGMENTS[1]]
    with pytest.raises(ValueError, match="^RECORD_TRANSPORT_CONFIGURATION_INVALID$"):
        run([], broken)


class Kubectl:
    def __init__(self, pods, exec_reply):
        self.pods, self.exec_reply, self.calls = pods, exec_reply, []

    def __call__(self, argv, *, timeout, env_extra, max_stdout_bytes, max_stderr_bytes):
        self.calls.append(argv)
        ok = {"complete": True, "truncated": False, "timed_out": False}
        if "get" in argv:
            name = argv[argv.index("pod") + 1]
            return {"returncode": 0, "stdout_bytes": json.dumps(self.pods[name]).encode(), "stderr_bytes": b"", "capture": ok}
        return {"returncode": 0, "stdout_bytes": json.dumps(self.exec_reply).encode(), "stderr_bytes": b"", "capture": ok}


def live(item, **change):
    pod = {"metadata": {"uid": item["pod_uid"], "deletionTimestamp": None},
           "status": {"containerStatuses": [{"name": item["container"], "containerID": item["container_id"],
                                             "restartCount": item["restart_count"]}]}}
    pod["metadata"].update(change)
    return pod


def test_kubernetes_sender_execs_only_in_the_bound_pods_of_the_target_namespace():
    kubectl = Kubectl({"engine-0": live(ENGINE), "collector-0": live(COLLECTOR)}, {"ok": True})
    sender = KubernetesSender(TARGET, runner=kubectl)
    result = sender.exec_bounded("collector", ["python3", "-c", "pass"], timeout=5, max_bytes=4096)
    assert result.returncode == 0 and json.loads(result.stdout_bytes) == {"ok": True}
    get, execute, again = kubectl.calls
    assert execute[:7] == ["kubectl", "--context=owned", "--request-timeout=6s", "-n", "run-a", "exec", "collector-0"]
    assert execute[-4:] == ["--", "python3", "-c", "pass"] and get == again
    with pytest.raises(ValueError, match="^RECORD_TRANSPORT_SENDER_UNVERIFIED$"):
        sender.exec_bounded("sink", ["true"], timeout=5)


def test_a_replaced_sender_pod_is_not_used():
    kubectl = Kubectl({"collector-0": live(COLLECTOR, uid="9" * 8 + "-9999-9999-9999-" + "9" * 12)}, {})
    with pytest.raises(ValueError, match="^RECORD_TRANSPORT_SENDER_UNVERIFIED$"):
        KubernetesSender(TARGET, runner=kubectl).exec_bounded("collector", ["true"], timeout=5)
    assert all("exec" not in call for call in kubectl.calls)


@pytest.mark.parametrize("damage", ["foreign-namespace", "unknown-sender", "engine-override"])
def test_target_declaration_is_closed(damage):
    target = json.loads(json.dumps(TARGET))
    declared = target["record_transport"]
    if damage == "foreign-namespace":
        declared["pods"]["collector"]["namespace"] = "other"
    elif damage == "unknown-sender":
        declared["segments"][1]["container"] = "sink"
    else:
        declared["pods"]["engine"] = COLLECTOR
    with pytest.raises(ValueError, match="^RECORD_TRANSPORT_TARGET_DECLARATION_INVALID$"):
        declared_transport(target)


def test_kubernetes_executor_runs_plt09_from_the_owned_target(tmp_path):
    path = tmp_path / "target.json"
    path.write_text(json.dumps(TARGET))
    reply = {"expected": DELIVERED, "wrong": REFUSED_PEER, "anonymous": NO_SENDER}
    kubectl = Kubectl({"engine-0": live(ENGINE), "collector-0": live(COLLECTOR)}, reply)
    executor = KubernetesAPITransportExecutor({"target": str(path)}, runner=kubectl)
    draft = executor.run(CHECK, environment(origin=DataOrigin.DECLARED), VALUES, None, tmp_path)
    assert draft.observations["record_transport_sender_verified"].value is True
    assert executor.version == record_transport.VERSION + "+k8s"
    with pytest.raises(ValueError, match="^KUBERNETES_RECORD_TRANSPORT_CONFIGURATION_INVALID$"):
        KubernetesAPITransportExecutor({"target": str(path), "record_segments": []}, runner=kubectl).run(
            CHECK, environment(), VALUES, None, tmp_path)
