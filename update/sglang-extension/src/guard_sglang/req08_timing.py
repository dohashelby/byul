"""Separate cold-start budgets from the authorized request window."""

POD_RUNNING_TIMEOUT_S = 240
ENGINE_READY_TIMEOUT_S = 900
GATEWAY_READY_TIMEOUT_S = 180
REQUEST_WINDOW_S = 300
GATEWAY_STANDBY_TIMEOUT_S = ENGINE_READY_TIMEOUT_S + POD_RUNNING_TIMEOUT_S + 120
OBSERVATION_WINDOW_S = GATEWAY_STANDBY_TIMEOUT_S + GATEWAY_READY_TIMEOUT_S + REQUEST_WINDOW_S


class Req08StartupBlocked(RuntimeError):
    """The selected request phase could not start."""


class Req08StageTimeout(Req08StartupBlocked):
    """An owned startup phase timed out before the selected requests."""

    def __init__(self, role, stage):
        if role not in {"engine", "gateway"} or stage not in {"running", "ready"}:
            raise ValueError("SGLANG_REQ08_UNKNOWN_STARTUP_STAGE")
        super().__init__(f"SGLANG_REQ08_{role.upper()}_{stage.upper()}_TIMEOUT")
