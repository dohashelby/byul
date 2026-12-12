"""Optional interface to the separately installed LAB audit wheel."""

from importlib import import_module
from importlib.util import find_spec
import os


def is_lab_inject_enabled(environ=None):
    env = os.environ if environ is None else environ
    return (env.get("BYUL_AUDIT_LAB_INJECT") or "").strip() == "1"


def _lab_fixture():
    if find_spec("byul_runtime_lab") is None or find_spec("byul_runtime_lab.injection") is None:
        return None
    return import_module("byul_runtime_lab.injection")


def maybe_run_lab_17_2_injection(payload, *, stage):
    fixture = _lab_fixture()
    if fixture is not None:
        return fixture.maybe_run_lab_17_2_injection(payload, stage=stage)
    return None


def maybe_run_lab_17_3_injection(payload):
    fixture = _lab_fixture()
    if fixture is not None:
        return fixture.maybe_run_lab_17_3_injection(payload)
    return None
