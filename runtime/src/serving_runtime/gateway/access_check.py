"""Validate a local access file or compare two grants using the live Gateway parser."""
from __future__ import annotations

import json
import sys

from .auth import AuthState, _parse_auth_bytes


def managed(state: AuthState):
    reserved = {role for route, roles in state.route_roles if route.startswith("GET ") for role in roles}
    return {p.principal_id: p for p in state.principals if reserved.isdisjoint(p.roles)}


def impact(before: AuthState, after: AuthState):
    old, new = managed(before), managed(after)
    common = old.keys() & new.keys()
    changed = sorted(key for key in common if old[key] != new[key])
    return dict(added=sorted(new.keys() - old.keys()), removed=sorted(old.keys() - new.keys()),
                changed=changed, unchanged=len(common) - len(changed))


def main():
    # Only a length (never credential material) is passed as an argument.
    raw = sys.stdin.buffer.read()
    if len(sys.argv) == 1:
        return 0 if _parse_auth_bytes("", raw).state == "ok" else 2
    if len(sys.argv) != 2 or not sys.argv[1].isdecimal():
        return 2
    offset = int(sys.argv[1])
    before = _parse_auth_bytes("", raw[:offset])
    after = _parse_auth_bytes("", raw[offset:])
    if before.state != "ok" or after.state != "ok":
        return 2
    print(json.dumps(impact(before, after)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
