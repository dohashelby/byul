"""Declared engine-record absence: the stock branch of the lifecycle executors (2026-12-13).

An engine release may run the one-boot stock campaign with no guard sensor overlay: no lifecycle,
callback or profiler sensor and no lifecycle `prepared` manifest. Its engine provider then declares,
per admitted executor, that the engine-internal records the executor reads are absent
(`EngineProvider.engine_record_absence(version, executor)` -> `cause`, `checks`, `next`). Every
provider returns None by default, so every existing path stays exactly as it is.

A side takes the declared branch for one check only when (a) the provider declares the absence for
the check's executor on the side's engine release and names the check, (b) the executor implements
the branch (`BRANCH_EXECUTORS`) and (c) the side's executor section names no `prepared` input (an
owned lab path with its own preparation keeps its own path). On that branch the executor sends only
the check's ordinary HTTP normal requests through the engine-neutral stock transport
(`runtime.kubernetes_stock_normal`), records what they really return, leaves every step that needs
engine records not attempted with the declared cause, stays DECLARED at most, and completes only
when that HTTP procedure ran cleanly. The run binding, the recipe, the reviewed dispatch and the
preparation checks do not ask for the absent prepared input on that branch.

Nothing here names an engine or a release: the declaration is the provider's data.
"""
from __future__ import annotations

import re
import uuid

from guard.models import canonical_json, sha256_hex, utcnow

from .record_time import parse_record_time

SCHEMA = 'guard-declared-record-absence/1'
INVALID = 'DECLARED_RECORD_ABSENCE_INVALID'
# Executors that implement the declared branch. Another executor keeps its own path (and its own
# gates) until it implements the branch, whatever the provider declares for it.
BRANCH_EXECUTORS = frozenset({'request_termination', 'initialization', 'profiler_observation'})
# Policy keys a run binding computes from the absent `prepared` input (omitted on the branch).
PREPARED_POLICY_KEYS = {'LIF-07': 'init_prepared_sha256', 'LIF-14': 'profiler_prepared_sha256'}
TARGET_CLASS = 'stock_declared_record_absence'
# Executor settings that configure a lifecycle reader; the branch has no reader and only records them.
READER_SETTINGS = ('node_image_verification', 'shared_lifecycle_session')
_CODE = re.compile(r'[A-Z][A-Z0-9_]{2,95}')
_CHECK = re.compile(r'[A-Z]{3}-[0-9]{2}')


def lookup(env, executor, check_id):
    """The provider's declared absence for this executor and check on `env`'s release, or None."""
    from guard.adapters.engine_provider import get_provider
    engine = getattr(env, 'engine', None)
    name, version = getattr(engine, 'name', None), getattr(engine, 'version', None)
    if type(name) is not str or type(version) is not str or type(executor) is not str:
        return None
    try:
        provider = get_provider(name)
    except ValueError:
        return None
    row = provider.engine_record_absence(version, executor)
    if row is None:
        return None
    if (type(row) is not dict or set(row) != {'cause', 'checks', 'next'}
            or type(row['cause']) is not str or _CODE.fullmatch(row['cause']) is None
            or type(row['checks']) is not list or not row['checks']
            or any(type(c) is not str or _CHECK.fullmatch(c) is None for c in row['checks'])
            or type(row['next']) is not str or not 0 < len(row['next']) <= 512):
        raise ValueError(INVALID)
    if check_id not in row['checks']:
        return None
    return {'schema': SCHEMA, 'executor': executor, 'check_id': check_id, 'cause': row['cause'],
            'next': row['next'], 'declaration_sha256': sha256_hex(canonical_json(row))}


def declared_branch(env, executor, check_id, settings):
    """The declaration when this side's check takes the declared branch (see the module text), or None."""
    if executor not in BRANCH_EXECUTORS or type(settings) is dict and 'prepared' in settings:
        return None
    return lookup(env, executor, check_id)


class EnvironmentBinding:
    """The side's environment for decisions `validate_policy(check, values)` cannot see otherwise.

    The preparation check calls `bind_environment` right after it builds the executor, and `run`
    binds the environment it receives; without a binding nothing is declared (existing behavior).
    """
    _record_environment = None

    def bind_environment(self, env):
        self._record_environment = env

    def bound_declared_absence(self, check):
        env = self._record_environment
        if env is None:
            return None
        return declared_branch(env, getattr(check, 'executor', None), getattr(check, 'id', None), self.cfg)


def unused_reader_settings(settings):
    return sorted(key for key in READER_SETTINGS if key in (settings or {}))


def send_normal(transport, case_id, request_id, start, end, diagnostics, codes):
    """One closed normal request through `transport.perform`; a trial row, never an exception.

    `codes`: {'probe', 'shape', 'window'} -> the check's own diagnostic codes. A request the
    transport refuses after an earlier transport failure is not attempted.
    """
    row = {'case_id': case_id, 'request_id_sha256': sha256_hex(request_id.encode()), 'attempted': False,
           'started_at': None, 'finished_at': None, 'outcome': None, 'binding_verified_before_after': False,
           'capture_complete': False, 'normal_shape_verified': False, 'policy_window_verified': False}
    if getattr(transport, 'failed', False):
        diagnostics.append(codes['probe'])
        row['diagnostic'] = codes['probe']
        return row
    try:
        now = utcnow()
        if not start <= now <= end:
            raise ValueError
        row.update(attempted=True, started_at=now.isoformat())
        result = transport.perform(case_id, request_id)
        row.update({key: result[key] for key in ('outcome', 'binding_verified_before_after', 'capture_complete',
                                                   'normal_shape_verified')})
        if row['normal_shape_verified'] is not True:
            diagnostics.append(codes['shape'])
    except Exception:
        diagnostics.append(codes['probe'])
    finally:
        if row['attempted']:
            row['finished_at'] = utcnow().isoformat()
        row['policy_window_verified'] = bool(
            row['started_at'] and start <= parse_record_time(row['started_at'])
            <= parse_record_time(row['finished_at']) <= end)
        if row['attempted'] and not row['policy_window_verified']:
            diagnostics.append(codes['window'])
    return row


def send_procedure(transport, procedure, cases, start, end, diagnostics, codes):
    """Send `cases` ((case id, X-Request-Id suffix), ...) of one procedure in order with one token."""
    token = uuid.uuid4().hex
    return [send_normal(transport, case_id, f'byul-{procedure}-{token}-{suffix}', start, end, diagnostics, codes)
            for case_id, suffix in cases]


def report(transport, diagnostics, code):
    """The transport's final report; a failing report is a recorded collection gap."""
    try:
        return transport.report()
    except Exception:
        diagnostics.append(code)
        return {'collection_gap': True, 'cleanup_errors': [code]}


def fixture(profile, procedure):
    """The comparison fixture: the branch's stock procedure is part of it, so a declared side and a
    side with engine records never compare as the same procedure."""
    from guard.runtime.kubernetes_stock_normal import PROFILE as STOCK_PROFILE
    return {'profile': profile, 'stock_normal_procedure': STOCK_PROFILE + ':' + procedure}


def summary_record(absence, settings):
    """What the evidence summary keeps about the declaration (no verdict input)."""
    return {**absence, 'target_class': TARGET_CLASS, 'engine_records_read': False,
            'unused_reader_settings': unused_reader_settings(settings)}
