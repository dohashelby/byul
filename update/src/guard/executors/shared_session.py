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


def covered(packet, deadline=0, *, exit_anchor=None, owned=frozenset()):
    """Census and per-recording live checkpoint coverage.

    With `exit_anchor` (engine monotonic ns of the member's earliest own row), a recording
    closed by its own process exit before that row counts as complete under
    `lifecycle_checkpoint.exit_closed` (2026-12-04 user decision). `owned` holds the indexes of
    recordings with this member's matched rows: those never take the exit path. The same rule
    applies to every shared-session member that passes its anchor. The END and the anchor
    are compared only in the owned recordings' one clock domain (`owned_clock`); without
    one, no recording takes the exit path.
    """
    from .lifecycle_checkpoint import covered as census_covered, recording_covered
    try:
        clock = owned_clock(packet, owned) if exit_anchor is not None else None
        anchor = exit_anchor if clock is not None else None
        return bool(packet and census_covered(packet)
                    and all(recording_covered(item, packet['session'], deadline, packet=packet,
                                              exit_anchor=None if index in owned else anchor, exit_clock=clock)
                            for index, item in enumerate(packet['recordings'])))
    except (KeyError, TypeError, ValueError):
        return False


CLOCK_KEYS = ('boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256')


def owned_clock(packet, owned):
    """The one clock domain of the owned recordings' START contexts, or None (none, mixed or unknown)."""
    try:
        clocks = {tuple(packet['recordings'][index]['capture']['records'][0]['payload']['context'][key]
                        for key in CLOCK_KEYS) for index in owned}
    except (KeyError, TypeError, IndexError, AttributeError):
        return None
    if len(clocks) != 1:
        return None
    value = clocks.pop()
    return None if any(v is None for v in value) else dict(zip(CLOCK_KEYS, value))


def exit_anchor(packet, match_rows):
    """(earliest engine monotonic ns, recording indexes) of a member's matched rows, or (None, set())."""
    try:
        rows = {(index, row['seq']): row['monotonic_ns'] for index, item in enumerate(packet['recordings'])
                for row in (item.get('capture') or {}).get('records') or []}
        own = [(index, rows[(index, seq)]) for matches in match_rows.values() for index, seq in matches
               if (index, seq) in rows]
    except (KeyError, TypeError, ValueError, AttributeError):
        return None, set()
    if not own or not all(type(stamp) is int for _, stamp in own):
        return None, set()
    return min(stamp for _, stamp in own), {index for index, _ in own}


FINALIZE_SCHEMA = 'guard-shared-lifecycle-finalize/1'


def shared_members(raw, pack):
    """Shared-session members of one side config (check id -> its merged executor section)."""
    from guard.configuration import SHARED_LIFECYCLE_OPTION, SHARED_LIFECYCLE_SESSION_ORDER, for_check
    table = (raw or {}).get('check_config') or {}
    if not any(type(entry) is dict and entry.get(SHARED_LIFECYCLE_OPTION) is True for entry in table.values()):
        return {}
    members = {}
    for cid in SHARED_LIFECYCLE_SESSION_ORDER:
        check = pack.checks.get(cid)
        if check is None:
            continue
        section = for_check(raw, check.executor, cid).get(check.executor)
        if type(section) is dict and section.get('prepared') and section.get('target'):
            members[cid] = section
    return members


def finalize(raw, env, pack, *, runner=None):
    """Seal one side's shared session after its dispatch (decision A side wrap-up).

    LIF-14 normally seals it; this closes it when LIF-14 was absent, aborted or
    stopped early. Sealing an already sealed session is a no-op on the engine side
    (the sealer reopens the existing SEALED control). The result is a diagnostic,
    never an EVD or a verdict input. Returns None when the side has no shared session.
    """
    from guard.collectors.file import load_bounded_json
    from guard.collectors.lifecycle import load_prepared
    from guard.models import canonical_json, sha256_hex
    from .kubernetes_lifecycle_capture import KubernetesLifecycleReader
    members = shared_members(raw, pack)
    if not members:
        return None
    report = {'schema': FINALIZE_SCHEMA, 'members': sorted(members), 'session': None, 'prepared_sha256': None,
              'sealed': False, 'diagnostic_codes': []}
    try:
        prepared_paths = {section['prepared'] for section in members.values()}
        if len(prepared_paths) != 1:
            raise ValueError('SHARED_SESSION_FINALIZE_PREPARED_DIVERGES')
        prepared = load_prepared(next(iter(prepared_paths)))
        report['session'], report['prepared_sha256'] = prepared['session'], sha256_hex(canonical_json(prepared))
        # The sealing member's target first; any member's Kubernetes target names the same engine Pod.
        order = sorted(members, key=lambda cid: cid != 'LIF-14')
        target = load_bounded_json(members[order[0]]['target'])
        if target['lab'] is not True:
            # Sealing writes the session control file: a state change, never done on a stock
            # target even under its qualified sensor overlay (2026-12-03 D3). The members there
            # close on live checkpoint coverage; the session stays open until the Pod goes.
            raise ValueError('SHARED_SESSION_FINALIZE_STOCK_TARGET_NOT_SEALED')
        native_target = {'schema': 'guard-kubernetes-lifecycle-target/1', 'lab': target['lab'],
                         'run_id': target['kubernetes']['run_id'], 'environment_ref': env.ref().model_dump(mode='json'),
                         'kubernetes': {key: target['kubernetes'][key] for key in ('context', 'engine')}}
        section = members[order[0]]
        reader = KubernetesLifecycleReader(native_target, env, prepared, runner=runner,
                                           binary=section.get('kubectl_binary', 'kubectl'))
        report['sealed'] = reader.seal_session().get('sealed') is True
        if not report['sealed']:
            report['diagnostic_codes'].append('SHARED_SESSION_FINALIZE_SEAL_UNAVAILABLE')
        if reader.report().get('parent_cleanup_unverified'):
            report['diagnostic_codes'].append('SHARED_SESSION_FINALIZE_READER_CLEANUP_UNVERIFIED')
    except ValueError as error:
        code = str(error) if str(error).startswith('SHARED_SESSION_FINALIZE_') else 'SHARED_SESSION_FINALIZE_UNAVAILABLE'
        report['diagnostic_codes'].append(code)
    except Exception:
        report['diagnostic_codes'].append('SHARED_SESSION_FINALIZE_UNAVAILABLE')
    return report
