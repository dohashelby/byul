"""SUP-03/04 closed code-selection and secondary-supply lists per engine version (adapter data).

Kept out of `adapters/vllm.py`, whose bytes are part of other producer qualifications.
A row with `source_reviewed: false` is a candidate list: consumers keep their scope
incomplete for it (no PASS) until the lists are reviewed against the installed bytes.
"""
from __future__ import annotations

import json
from pathlib import Path

ASSETS = {"vllm": Path(__file__).resolve().parent / "assets" / "vllm_code_selection_surface.json"}
KEYS = ("source_reviewed", "args", "env", "secondary_args", "secondary_env")


def lookup(engine, version):
    """The row of (engine, version), or None for an unlisted engine or version."""
    path = ASSETS.get(engine)
    if path is None:
        return None
    document = json.loads(path.read_text(encoding="utf-8"))
    rows = [row for row in document.get("rows", [])
            if row.get("engine") == engine and row.get("version") == version]
    if len(rows) != 1 or set(KEYS) - set(rows[0]):
        return None
    return {key: rows[0][key] for key in KEYS}


FORMS_KEY = "launch_arg_forms"


def arg_forms(engine, version):
    """The launch-argument spellings the (engine, version) parser accepts, or None.

    Kept beside the lists (`launch_arg_forms` of the same row) so the consumers fold only the
    spellings this release's parser is shown to accept; `executors.launch_arg_forms` validates it.
    """
    path = ASSETS.get(engine)
    if path is None:
        return None
    document = json.loads(path.read_text(encoding="utf-8"))
    rows = [row for row in document.get("rows", [])
            if row.get("engine") == engine and row.get("version") == version]
    if len(rows) != 1:
        return None
    return rows[0].get(FORMS_KEY)
