"""Reading the per-version shared lifecycle session without sealing it (2026-11-30, decision A).

Only the last member of the shared group seals the session. Earlier members read a
live checkpoint prefix: the census must be stable, every recording must end in a
checkpoint marker written at or after `deadline` (engine monotonic ns), and the
capture keeps `observed_prefix_only` / no durability claim. Anything else is a gap.
"""
from __future__ import annotations

# The campaign sensor writes a checkpoint about every second; members whose
# projection has no engine-side deadline wait this long before reading.
CHECKPOINT_SETTLE_SECONDS = 2.0


def covered(packet, deadline=0):
    from .lifecycle_checkpoint import covered as census_covered, recording_covered
    try:
        return bool(packet and census_covered(packet)
                    and all(recording_covered(item, packet['session'], deadline, packet=packet)
                            for item in packet['recordings']))
    except (KeyError, TypeError, ValueError):
        return False
