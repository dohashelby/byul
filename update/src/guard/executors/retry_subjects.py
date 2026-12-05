"""LIF-12 automatic-retry subjects outside the engine: a closed enterprise declaration.

2026-12-04 user decision ("남은 PASS 경로 세 갈래를 연다"): on the engine path the engine
subject is observed (engine assignments per client call) with its source basis (the
engine modules the lifecycle loader checked against their pinned bytes). Gateway, SDK
and application retries are not observed here; the enterprise declares them forbidden or
not configured in its policy, and that declaration stays DECLARED. "Not applicable" is not
an accepted value: a subject with any other state is outside what this path can show and
leaves the scope incomplete.
"""
from __future__ import annotations

import re

SCHEMA = 'guard-retry-subject-declaration/1'
SUBJECTS = ('gateway', 'sdk', 'app')
# What a declaration may say about a subject outside the engine path.
DECLARED_ABSENT = frozenset({'FORBIDDEN', 'NOT_CONFIGURED'})
DECLARED_PRESENT = frozenset({'ALLOWED', 'CONFIGURED'})
KEYS = frozenset({'schema', 'declared_by', 'policy_document_sha256', 'measured_path', 'subjects'})
# The only path this executor measures: client calls straight to the engine.
MEASURED_PATH = 'engine_direct'


def validate(value):
    """The normalized declaration, or ValueError('RETRY_SUBJECT_DECLARATION_INVALID')."""
    try:
        if type(value) is not dict or set(value) != KEYS or value['schema'] != SCHEMA:
            raise ValueError
        if type(value['declared_by']) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}', value['declared_by']) is None:
            raise ValueError
        if type(value['policy_document_sha256']) is not str or re.fullmatch('[0-9a-f]{64}', value['policy_document_sha256']) is None:
            raise ValueError
        if value['measured_path'] != MEASURED_PATH:
            raise ValueError
        rows = value['subjects']
        if type(rows) is not list or len(rows) != len(SUBJECTS):
            raise ValueError
        states = {}
        for row in rows:
            if (type(row) is not dict or set(row) != {'subject', 'automatic_retry'} or row['subject'] not in SUBJECTS
                    or row['subject'] in states or row['automatic_retry'] not in DECLARED_ABSENT | DECLARED_PRESENT):
                raise ValueError
            states[row['subject']] = row['automatic_retry']
    except (KeyError, TypeError, ValueError):
        raise ValueError('RETRY_SUBJECT_DECLARATION_INVALID') from None
    return {'schema': SCHEMA, 'declared_by': value['declared_by'], 'policy_document_sha256': value['policy_document_sha256'],
            'measured_path': MEASURED_PATH, 'subjects': [{'subject': s, 'automatic_retry': states[s]} for s in SUBJECTS]}


def subject_step(declaration, source_modules):
    """(activation step row, missing kinds) for the retry subjects of one run.

    `declaration`: a `validate` result or None. `source_modules`: the projection's
    `source_modules` (verified/unverified engine modules).
    """
    verified = list((source_modules or {}).get('verified') or [])
    missing = []
    if declaration is None:
        missing.append('RETRY_SUBJECT_DECLARATION_UNAVAILABLE')
    elif any(row['automatic_retry'] not in DECLARED_ABSENT for row in declaration['subjects']):
        # A declared retry outside the engine is not measured on the engine-direct path.
        missing.append('RETRY_SUBJECT_OUTSIDE_ENGINE_UNOBSERVED')
    if not verified:
        missing.append('ENGINE_RETRY_SOURCE_BASIS_UNAVAILABLE')
    step = {'kind': 'RETRY_SUBJECTS',
            'engine': {'automatic_retry': 'OBSERVED', 'basis': 'engine assignments per client call',
                       'source_modules': verified,
                       'unverified_modules': list((source_modules or {}).get('unverified') or []),
                       'origin_ceiling': 'DECLARED', 'producer_authenticated': False},
            'declared': None if declaration is None else {
                'declared_by': declaration['declared_by'], 'policy_document_sha256': declaration['policy_document_sha256'],
                'measured_path': declaration['measured_path'], 'subjects': declaration['subjects'], 'origin': 'DECLARED'},
            'trigger': 'CONNECTION_CLOSED'}
    return step, missing
