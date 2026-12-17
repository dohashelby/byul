"""집계 규칙 (SPEC §4.7): 점검 → 보호 목적 → 영역. 순서를 바꾸지 않는다."""

from __future__ import annotations

from typing import Iterable

from guard.models import SecurityFailureTag, Verdict

from .compare import BASIS_CONFIRMED, BASIS_LEGACY, BASIS_UNVERIFIED, failure_basis


def aggregate(verdicts: Iterable[Verdict], inventory_complete: bool) -> Verdict:
    """Legacy and binary-v1 aggregation, kept for sealed reports and their replay."""
    vs = [Verdict(v) for v in verdicts]
    if Verdict.FAIL in vs:
        return Verdict.FAIL
    if Verdict.UNKNOWN in vs or not inventory_complete:
        return Verdict.UNKNOWN
    if Verdict.PASS in vs:
        return Verdict.PASS
    return Verdict.NOT_APPLICABLE


def aggregate_v2(
    pairs: Iterable[tuple[Verdict, Iterable[SecurityFailureTag]]], inventory_complete: bool,
) -> tuple[Verdict, str | None, list[SecurityFailureTag]]:
    """binary-v2 aggregation: (verdict, failure basis, failure tags). Never returns UNKNOWN.

    1. Any confirmed FAIL -> FAIL (CONFIRMED_VIOLATION).
    2. Otherwise any unproven FAIL, sealed UNKNOWN or incomplete inventory -> FAIL (UNVERIFIED).
    3. Otherwise any PASS -> PASS.
    4. Otherwise NOT_APPLICABLE (only from PLAN applicability, never from a judge).
    """
    items = [(Verdict(v), list(tags or ())) for v, tags in pairs]
    bases = [(failure_basis(v, tags), tags) for v, tags in items]
    tags: set[SecurityFailureTag] = set()
    if any(basis == BASIS_CONFIRMED for basis, _ in bases):
        tags.add(SecurityFailureTag.CONFIRMED_VIOLATION)
        for basis, group in bases:
            if basis in (BASIS_CONFIRMED, BASIS_UNVERIFIED):
                tags.update(group)
        return Verdict.FAIL, "CONFIRMED_VIOLATION", sorted(tags)
    unverified = [group for basis, group in bases if basis == BASIS_UNVERIFIED]
    legacy = any(basis == BASIS_LEGACY for basis, _ in bases)
    if unverified or legacy or not inventory_complete:
        for group in unverified:
            tags.update(group)
        if legacy or not inventory_complete or not tags:
            tags.add(SecurityFailureTag.INSUFFICIENT_EVIDENCE)
        return Verdict.FAIL, "UNVERIFIED", sorted(tags)
    if any(v == Verdict.PASS for v, _ in items):
        return Verdict.PASS, None, []
    return Verdict.NOT_APPLICABLE, None, []


def aggregate_v3(
    pairs: Iterable[tuple[Verdict, Iterable[SecurityFailureTag]]], inventory_complete: bool,
) -> tuple[Verdict, str | None, list[SecurityFailureTag]]:
    """binary-v3 aggregation (2026-12-09): (verdict, failure basis, failure tags). Never returns UNKNOWN.

    Input pairs are (verdict, reason tags). Every binary-v3 FAIL is a confirmed HIGH-impact violation.
    1. Any FAIL -> FAIL (CONFIRMED_VIOLATION, union of the FAIL tags).
    2. Otherwise any PASS, sealed UNKNOWN or incomplete inventory -> PASS (the incomplete inventory
       is shown by ``inventory_complete=false`` and the report limitations).
    3. Otherwise NOT_APPLICABLE (only from PLAN applicability, never from a judge).
    """
    items = [(Verdict(v), list(tags or ())) for v, tags in pairs]
    fails = [tags for v, tags in items if v == Verdict.FAIL]
    if fails:
        tags: set[SecurityFailureTag] = {SecurityFailureTag.CONFIRMED_VIOLATION}
        for group in fails:
            tags.update(group)
        return Verdict.FAIL, "CONFIRMED_VIOLATION", sorted(tags)
    if not inventory_complete or any(v != Verdict.NOT_APPLICABLE for v, _ in items):
        return Verdict.PASS, None, []
    return Verdict.NOT_APPLICABLE, None, []
