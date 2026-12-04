"""Exact scalar context/reference helpers privately reused from reviewed A sources."""
import re
_CONTEXT = frozenset({'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256'})

def _integer(value, low=0):
    return type(value) is int and low <= value < 2**63

def _context(value):
    return (type(value) is dict and set(value) == _CONTEXT
        and all(_integer(value[k], 0 if k == 'uid' else 1) for k in ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
        and all(type(value[k]) is str and re.fullmatch('[0-9a-f]{64}', value[k]) for k in ('boot_sha256', 'time_offsets_sha256')))
