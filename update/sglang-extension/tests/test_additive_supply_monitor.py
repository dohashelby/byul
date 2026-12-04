"""Exercise loader accounting on stdlib-owned objects, never on an engine."""

import json
from pathlib import Path
import runpy


def test_packaged_monitor_keeps_distinct_loader_tasks_and_restores_other_tool(capsys):
    runpy.run_path(str(Path(__file__).with_name("supply_monitor_probe.py")), run_name="__main__")
    result = json.loads(capsys.readouterr().out)
    assert result["example_only"] is True
    assert result["loader_returns"] == result["native_exit_returns"] == 2
    assert result["same_thread_distinct_activations"] is True
    assert result["tool3_released"] is True
    assert result["other_tool_callback_preserved"] is True
