"""Warn when a principal limit cannot bind before the Gateway global limit."""

import sys

from serving_runtime.gateway.auth import CHAT_ROUTE, COMPLETIONS_ROUTE, load_auth


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: python -m tools.check_admission_limits AUTH_CONFIG GLOBAL_LIMIT", file=sys.stderr)
        return 2
    try:
        global_limit = int(sys.argv[2])
        if global_limit <= 0:
            raise ValueError
    except ValueError:
        print("GLOBAL_LIMIT must be a positive integer", file=sys.stderr)
        return 2
    state = load_auth(sys.argv[1])
    if state.state != "ok":
        print(f"Admission limits unavailable ({state.error_code or state.state})", file=sys.stderr)
        return 1
    inference_roles = set(state.roles_for(CHAT_ROUTE)) | set(state.roles_for(COMPLETIONS_ROUTE))
    count = sum(
        1 for principal in state.principals
        if not principal.disabled and inference_roles.intersection(principal.roles)
        and principal.rate_limit is not None and principal.rate_limit.max_concurrent is not None
        and principal.rate_limit.max_concurrent >= global_limit
    )
    if count:
        print(f"WARNING: {count} inference principal limit(s) >= Gateway global limit {global_limit}.",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
