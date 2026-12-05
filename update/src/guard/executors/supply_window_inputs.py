"""Role files of a before-main supply window check (SUP-03, SUP-04; 2026-12-04 user decision).

guard pins the bytes the front step announces (`application._verify_supply_window`) and passes
them to the executor as `_supply_window_role_digests`. The executor reads each role's target
and prepared file only through those pins; any other byte is refused.
"""
from __future__ import annotations

from guard.adapters.vllm_file_read_sensor import dependency
from guard.configuration import SUPPLY_WINDOW_DIGEST_KEYS, SUPPLY_WINDOW_ROLE_FILES, SUPPLY_WINDOW_ROLES
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

_LIMIT = 4 * 1024 * 1024


def requested(cfg):
    """True when the executor section names window roles (both, nothing else decides it)."""
    return type(cfg) is dict and any(role in cfg for role in SUPPLY_WINDOW_ROLES)


def read_roles(cfg, pins):
    """{role: {"target": dict, "target_sha256": canonical sha, "prepared": dict}} or ValueError."""
    if (type(pins) is not dict or set(pins) != SUPPLY_WINDOW_DIGEST_KEYS
            or any(type(cfg.get(role)) is not dict or set(cfg[role]) != set(SUPPLY_WINDOW_ROLE_FILES)
                   for role in SUPPLY_WINDOW_ROLES)):
        raise ValueError('SUPPLY_WINDOW_ROLE_INPUTS_UNPINNED')
    out = {}
    for role in SUPPLY_WINDOW_ROLES:
        try:
            target = strict_json(dependency(cfg[role]['target'], pins[role + '_target']), limit=_LIMIT)
            prepared = strict_json(dependency(cfg[role]['prepared'], pins[role]), limit=_LIMIT)
        except (OSError, TypeError, ValueError):
            raise ValueError('SUPPLY_WINDOW_ROLE_INPUT_CHANGED') from None
        if type(target) is not dict or target.get('lab') is not True or type(prepared) is not dict:
            raise ValueError('SUPPLY_WINDOW_ROLE_INPUT_INVALID')
        out[role] = {'target': target, 'target_sha256': sha256_hex(canonical_json(target)), 'prepared': prepared}
    return out
