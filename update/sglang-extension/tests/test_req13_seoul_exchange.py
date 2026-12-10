"""Focused regression for the Seoul REQ-13 Run Command receipt transport."""

import importlib
from io import BytesIO
import json
from pathlib import Path
from subprocess import CompletedProcess

import pytest


@pytest.fixture
def exchange(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools"))
    return importlib.import_module("req13_seoul_exchange")


def _ipc_failure():
    return {"Status": "Failed",
            "StandardOutputContent": "document process failed unexpectedly: ipc messaging received timeout signal",
            "StandardErrorContent": ""}


@pytest.mark.parametrize("condition", ["recover", "expired", "restarted", "replaced", "api_error"])
def test_feed_reports_error_while_waiting_for_the_same_engine(exchange, condition):
    feed = importlib.import_module("run_req13_target_feed")
    import guard.runtime.kubernetes_binding as bindings

    binding = {"namespace": "trial", "namespace_uid": "namespace-id", "pod": "engine-pod", "pod_uid": "old-uid",
               "container": "engine", "container_id": "container", "image": "approved-image",
               "image_id": "image-id", "restart_count": 0, "node": "worker", "pod_ip": "10.0.0.1",
               "started_at": "2026-12-08T08:00:00Z"}
    pod = {"metadata": {"name": "engine-pod", "namespace": "trial", "uid": "old-uid",
                        "labels": {"guard.run": "test-run"}},
           "spec": {"nodeName": "worker", "containers": [{"name": "engine", "image": "approved-image"}]},
           "status": {"phase": "Running", "podIP": "10.0.0.1",
                      "conditions": [{"type": "Ready", "status": "True"}],
                      "containerStatuses": [{"name": "engine", "ready": True, "restartCount": 0,
                                             "containerID": "container", "imageID": "image-id",
                                             "state": {"running": {"startedAt": binding["started_at"]}}}]}}
    state = pod["status"]["containerStatuses"][0]
    now = 0
    returncode = 0

    def invoke(argv):
        return CompletedProcess(argv, returncode, json.dumps({"items": [pod]}), "")

    assert feed.verify_owned_pod is bindings.verify_owned_pod
    query = feed.OwnedPodQuery("test-run", binding, invoke, clock=lambda: now)
    assert query(["kubectl"]).returncode == 0
    state["ready"] = False
    assert query(["kubectl"]).returncode == 1
    assert query.may_recover

    if condition == "recover":
        state["ready"] = True
    elif condition == "expired":
        now = feed.READINESS_RECOVERY_SECONDS
    elif condition == "restarted":
        state["restartCount"] += 1
    elif condition == "replaced":
        pod["metadata"]["uid"] = "other-uid"
    else:
        returncode = 1
    assert query(["kubectl"]).returncode == (0 if condition == "recover" else 1)
    assert not query.may_recover


def test_ipc_error_recovers_using_one_batch_per_poll(exchange, monkeypatch, capsys):
    sends, sleeps = [], []
    frames = iter([_ipc_failure(), {"Status": "Success", "StandardOutputContent": "candidate\n"}])

    def send(node, commands, purpose, *, budget):
        sends.append((node, commands, purpose, budget))
        return f"command-{len(sends)}"

    monkeypatch.setattr(exchange, "send", send)
    monkeypatch.setattr(exchange, "wait", lambda *args: next(frames))
    monkeypatch.setattr(exchange.time, "sleep", sleeps.append)
    names = {"candidate": "/owned/candidate-feed.json", "baseline": "/owned/baseline-feed.json"}

    assert exchange._checked_files(exchange.CONTROL, names, deadline=float("inf")) == {"candidate"}
    assert sends[0] == sends[1]
    assert len(sends[0][1]) == 2
    assert len(sends) == 2 and sleeps == [4]
    log = capsys.readouterr().out
    assert "command-1" in log and "SSM_WORKER_IPC_TIMEOUT" in log


@pytest.mark.parametrize(("status", "detail", "attempts"), [
    ("Failed", "ipc messaging received timeout signal", 3),
    ("Failed", "permission denied", 1),
    ("Cancelled", "ipc messaging received timeout signal", 1),
])
def test_only_a_terminal_ipc_failure_gets_bounded_retries(exchange, monkeypatch, status, detail, attempts):
    sends, sleeps = [], []
    monkeypatch.setattr(exchange, "send", lambda *a, **kw: sends.append(a) or "command")
    monkeypatch.setattr(exchange, "wait", lambda *a: {"Status": status, "StandardOutputContent": detail})
    monkeypatch.setattr(exchange.time, "sleep", sleeps.append)

    with pytest.raises(RuntimeError, match="REQ13_RECEIPT_CHECK_FAILED"):
        exchange._checked_files(exchange.CONTROL, {"a": "/owned/a"}, deadline=float("inf"))
    assert len(sends) == attempts
    assert sleeps == ([4, 8] if attempts == 3 else [])


def test_remaining_campaign_budget_limits_receipt_retry(exchange, monkeypatch):
    sends, sleeps, budgets = [], [], []
    monkeypatch.setattr(exchange.time, "monotonic", lambda: 100)
    monkeypatch.setattr(exchange.time, "sleep", sleeps.append)
    monkeypatch.setattr(exchange, "send", lambda *a, **kw: sends.append(a) or "command")
    monkeypatch.setattr(exchange, "wait", lambda node, command, budget: budgets.append(budget) or _ipc_failure())

    with pytest.raises(RuntimeError, match="REQ13_RECEIPT_CHECK_FAILED"):
        exchange._checked_files(exchange.CONTROL, {"a": "/owned/a"}, deadline=103)
    assert len(sends) == 1 and sleeps == [] and budgets == [3]


def test_bad_receipt_output_does_not_count_as_readiness(exchange, monkeypatch):
    monkeypatch.setattr(exchange, "send", lambda *a, **kw: "command")
    monkeypatch.setattr(exchange, "wait", lambda *a: {"Status": "Success", "StandardOutputContent": "unexpected"})
    with pytest.raises(ValueError, match="REQ13_RECEIPT_CHECK_INVALID"):
        exchange._checked_files(exchange.CONTROL, {"a": "/owned/a"}, deadline=float("inf"))


def test_running_trial_is_not_cancelled_after_a_single_ipc_failure(exchange, monkeypatch):
    commands, stops, sleeps = [], [], []
    polls = iter([{"Status": "InProgress"}, {"Status": "Success"}])
    receipts = iter([_ipc_failure(), {"Status": "Success", "StandardOutputContent": ""}])
    monkeypatch.setattr(exchange, "invocation", lambda *args: next(polls))
    monkeypatch.setattr(exchange, "wait", lambda *args: next(receipts))
    monkeypatch.setattr(exchange.time, "sleep", sleeps.append)
    monkeypatch.setattr(exchange, "_stop", lambda node, command: stops.append(command))

    def send(node, steps, purpose, *, budget):
        commands.append(steps)
        return f"command-{len(commands)}"

    monkeypatch.setattr(exchange, "send", send)
    result = exchange._run_selected("/owned", "attempt", "pin", "/owned/exchange", "", 100)
    assert result == ("command-1", {"Status": "Success"}, {})
    assert stops == ["command-1"]
    assert len(commands) == 3 and len(commands[1]) == 2 and commands[1] == commands[2]
    assert sleeps == [4, 8]


@pytest.mark.parametrize("sides", [("candidate", "baseline"), ("candidate",)])
def test_selected_versions_publish_only_their_own_receipts(exchange, monkeypatch, sides):
    attempt = "ATTEMPT-FIXTURE"
    commands, stops, published = [], [], []
    receipts = [{"candidate-binding"}, set(), {"candidate-finish"}]
    if "baseline" in sides:
        receipts[-1].add("baseline-binding")
        receipts.extend([set(), {"baseline-finish"}])
    controllers = iter([{"Status": "InProgress"}] * len(receipts) + [{"Status": "Success"}])
    controller_receipts = iter(receipts)

    def check(node, paths, *, deadline):
        result = next(controller_receipts) if node == exchange.CONTROL else set(paths)
        assert result <= paths.keys()
        assert all(name.split("-", 1)[0] in sides for name in paths)
        return result

    def send(node, steps, purpose, *, budget):
        commands.append((node, steps))
        return f"command-{len(commands)}"

    def get(node, path, *, purpose, limit):
        side = "candidate" if "candidate" in path else "baseline"
        if path.endswith("-ready.json"):
            return side.encode()
        return json.dumps({"attempt": attempt, "side": side,
                           "root": f"/srv/serving/guard-env-s/env-s-r48-scope/{side}/req13/{attempt}/gateway",
                           "run": f"req13-{side}", "binding": {}}).encode()

    monkeypatch.setattr(exchange, "_checked_files", check)
    monkeypatch.setattr(exchange, "send", send)
    monkeypatch.setattr(exchange, "invocation", lambda *args: next(controllers))
    monkeypatch.setattr(exchange, "get", get)
    monkeypatch.setattr(exchange, "put", lambda *args, **kwargs: None)
    monkeypatch.setattr(exchange, "_publish_receipt", lambda *args: published.append(args))
    monkeypatch.setattr(exchange, "_stop", lambda node, command: stops.append((node, command)))
    monkeypatch.setattr(exchange.time, "sleep", lambda seconds: None)

    flags = {} if "baseline" in sides else {"sides": sides}
    _, _, statuses = exchange._run_selected("/owned", attempt, "pin", "/owned/exchange", "", 100, **flags)
    assert tuple(statuses) == sides
    assert all(status["ready"] for status in statuses.values())
    assert [(path, raw) for _, path, raw in published] == [
        (f"/owned/exchange/{side}-feed-ready.json", side.encode()) for side in sides
    ]
    assert stops == [(exchange.WORKER, f"command-{i}") for i in range(2, len(sides) + 2)] + [
        (exchange.CONTROL, "command-1")
    ]


@pytest.mark.parametrize("match", [True, False])
def test_seoul_feed_verifies_instance_identity_independently_of_hostname(exchange, match):
    feed = importlib.import_module("run_req13_target_feed")
    expected = {"accountId": "123456789012", "instanceId": exchange.WORKER,
                "privateIp": "172.31.8.238", "region": "ap-northeast-2"}
    observed = {**expected, "privateIp": "172.31.8.238" if match else "172.31.8.239"}
    calls = []

    def open_url(request, *, timeout):
        calls.append((request, timeout))
        if request.get_method() == "PUT":
            return BytesIO(b"example-imdsv2-token")
        return BytesIO(json.dumps(observed).encode())

    if match:
        feed.verify_seoul_worker(expected, open_url=open_url)
    else:
        with pytest.raises(ValueError, match="REQ13_FEED_WORKER_IDENTITY_CHANGED"):
            feed.verify_seoul_worker(expected, open_url=open_url)
    assert [request.full_url for request, _ in calls] == [
        "http://169.254.169.254/latest/api/token",
        "http://169.254.169.254/latest/dynamic/instance-identity/document",
    ]
    assert calls[1][0].get_header("X-aws-ec2-metadata-token") == "example-imdsv2-token"


def test_failed_worker_feed_lets_controller_finish_rollback(exchange, monkeypatch):
    attempt = "ATTEMPT-FIXTURE"
    events = []
    polls = iter(["InProgress", "InProgress", "InProgress", "Failed", "Failed"])
    receipts = iter([{"candidate-binding"}, set(), {"candidate-finish"}])
    worker = {"accountId": "123456789012", "instanceId": exchange.WORKER,
              "privateIp": "172.31.8.238", "region": "ap-northeast-2"}

    def status(node, command):
        state = next(polls) if node == exchange.CONTROL else "Failed"
        events.append((command, state))
        return {"Status": state}

    def send(node, steps, purpose, *, budget):
        if node == exchange.WORKER:
            assert "--seoul-worker-identity" in steps[0]
            assert exchange.WORKER in steps[0]
        return "controller" if node == exchange.CONTROL else "worker"

    monkeypatch.setattr(exchange, "send", send)
    monkeypatch.setattr(exchange, "invocation", status)
    monkeypatch.setattr(exchange, "_checked_files",
                        lambda node, paths, *, deadline: next(receipts) if node == exchange.CONTROL else set())
    monkeypatch.setattr(exchange, "get", lambda *args, **kwargs: json.dumps({
        "side": "candidate", "attempt": attempt, "run": "fixture",
        "root": f"/srv/serving/guard-env-s/env-s-r48-scope/candidate/req13/{attempt}/gateway",
        "binding": {},
    }))
    monkeypatch.setattr(exchange, "put", lambda *args, **kwargs: None)
    monkeypatch.setattr(exchange, "aws", lambda *args: pytest.fail(f"Unexpected cancellation: {args}"))
    monkeypatch.setattr(exchange.time, "sleep", lambda seconds: None)
    _, frame, statuses = exchange._run_selected(
        "/owned", attempt, "pin", "/owned/exchange", "", 200, seoul_worker_identity=worker,
    )
    assert frame["Status"] == "Failed"
    assert statuses["candidate"]["feed_terminal_status"] == "Failed"
    assert not statuses["candidate"]["ready"]
    assert events.count(("controller", "InProgress")) == 3
