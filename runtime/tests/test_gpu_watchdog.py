from labtools.gpu_watchdog import ACTIVE, EXPIRED, UNAVAILABLE, check, mark


def test_rollout_wait_heartbeats_extend_idle_deadline(tmp_path):
    heartbeat = tmp_path / "block.json"
    mark(heartbeat, "KV12", "rollout_wait", boot="same", now=100)
    mark(heartbeat, "KV12", "rollout_wait", boot="same", now=149)
    assert check(heartbeat, 50, boot="same", now=160)[0] == ACTIVE
    assert check(heartbeat, 50, boot="same", now=199)[0] == EXPIRED
    assert check(heartbeat, 50, boot="other", now=300)[0] == UNAVAILABLE



def test_bounded_deploy_wait_publishes_while_command_is_running():
    import sys

    from labtools.gpu_watchdog import run_block

    marks = []
    result = run_block([sys.executable, "-c", "import time; time.sleep(0.22)"],
                       lambda: marks.append(True), interval=0.05, timeout=2)
    assert result == 0 and len(marks) >= 3



def test_shutdown_action_runs_only_for_valid_expired_heartbeat(tmp_path):
    from labtools.gpu_watchdog import ACTIVE, UNAVAILABLE, mark, shutdown_if_expired

    path = tmp_path / "heartbeat.json"
    actions = []
    clock = {"boot": "same-boot", "now": 61}
    action = lambda: actions.append("shutdown")
    assert shutdown_if_expired(path, 60, **clock, shutdown=action) == UNAVAILABLE
    mark(path, "wait", "rollout", boot="same-boot", now=2)
    assert shutdown_if_expired(path, 60, **clock, shutdown=action) == ACTIVE
    assert actions == []
    assert shutdown_if_expired(path, 60, boot="same-boot", now=62, shutdown=action) == ACTIVE
    assert actions == ["shutdown"]
