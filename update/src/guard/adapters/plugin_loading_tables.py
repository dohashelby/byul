"""SUP-10 plugin loader case tables per engine (data: `assets/plugin_loading_tables.json`).

A table names the harmless fixture's entry-point groups, marker names and phases, and for each case
the configuration (`variable`, `configured`; None: unset) and the plugin names the group's reference
loader promises to keep to (`allowed`; None: no promise, the markers are observations only), plus
phases that may never run (`forbidden_phases`). `group_phases` (None: every phase) limits the markers
a case judges to its own group's. The vLLM table is the original ten `plugin_loading` cases. A table
is engine data; it never certifies an installed loader, a run or a PASS.
"""
from __future__ import annotations

from copy import deepcopy
from functools import lru_cache
import json
from pathlib import Path

SCHEMA = "guard-plugin-loading-tables/1"
_TABLE_FIELDS = frozenset({"basis", "runner_contract", "variables", "groups", "names", "phases", "group_phases",
                           "cases"})
_CASE_FIELDS = frozenset({"case_id", "group", "variable", "configured", "allowed", "forbidden_phases"})


def _names(value, *, empty=False):
    """A list of distinct non-empty strings (empty only when allowed)."""
    return bool(type(value) is list and (empty or value) and all(type(item) is str and item for item in value)
                and len(set(value)) == len(value))


def _valid_case(case, table, seen):
    return bool(type(case) is dict and set(case) == _CASE_FIELDS
                and type(case["case_id"]) is str and case["case_id"] and case["case_id"] not in seen
                and type(case["group"]) is str and case["group"] in table["groups"]
                and type(case["variable"]) is str and case["variable"] in table["variables"]
                and (case["configured"] is None or type(case["configured"]) is str)
                and (case["allowed"] is None
                     or _names(case["allowed"], empty=True) and set(case["allowed"]) <= set(table["names"]))
                and _names(case["forbidden_phases"], empty=True)
                and set(case["forbidden_phases"]) <= set(table["phases"]))


def _valid(table):
    if (type(table) is not dict or set(table) != _TABLE_FIELDS or type(table["basis"]) is not str
            or not all(_names(table[key]) for key in ("variables", "groups", "names", "phases"))
            or table["runner_contract"] is not None and type(table["runner_contract"]) is not str):
        return False
    by_group = table["group_phases"]
    if by_group is not None and (type(by_group) is not dict or set(by_group) != set(table["groups"])
                                 or any(not _names(phases) or not set(phases) <= set(table["phases"])
                                        for phases in by_group.values())):
        return False
    if type(table["cases"]) is not list or not table["cases"]:
        return False
    seen = set()
    for case in table["cases"]:
        if not _valid_case(case, table, seen):
            return False
        seen.add(case["case_id"])
    return True


@lru_cache(maxsize=1)
def _catalog():
    document = json.loads((Path(__file__).with_name("assets") / "plugin_loading_tables.json").read_bytes())
    if (type(document) is not dict or document.get("schema") != SCHEMA or type(document.get("engines")) is not dict
            or document.get("default_engine") not in document["engines"]
            or not all(_valid(table) for table in document["engines"].values())):
        raise ValueError("PLUGIN_LOADING_TABLES_INVALID")
    return document


def engines():
    """Engines that have a SUP-10 case table."""
    return tuple(sorted(_catalog()["engines"]))


def table(engine=None):
    """A copy of `engine`'s case table with its `engine` name; None selects the data's default engine.

    An engine without a table returns None (the caller records the gap; no other engine's table is used).
    """
    document = _catalog()
    key = document["default_engine"] if engine is None else engine
    found = document["engines"].get(key) if type(key) is str else None
    return None if found is None else {"engine": key, **deepcopy(found)}
