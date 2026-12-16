"""Registration rows of requalify-e861976d3e6a (2026-12-08, source commit fb794ac0, verdict READY).

The eight qualification bundles (0.30.0 and 0.31.0 x native_input, runner_consumption,
sampling_limits, v1_kernel_graph) are copied verbatim from that run. The unchanged review tool
derives the rows from them; the live registries must hold exactly those rows. Rows are never
written by hand: when a live row is missing the test fails and prints the derived document
(`DERIVED_REGISTRATION`), which a reviewed commit copies.

Rows are derived with the producer identity each bundle recorded, so this stays a provenance
check of the committed rows; whether a row still matches the current checkout is the
registry's own lookup (`stock_producer_registration`), not this test.
"""
from __future__ import annotations

import json
from pathlib import Path

from guard.collectors import native_input_qualification as qualification
from guard.executors import stock_producer_registration as registry
from guard.models import canonical_json
from tools import producer_requalification as tool

ROOT = Path(__file__).parent / 'fixtures' / 'requalify-e861976d3e6a'
BUNDLES = sorted(path.parent for path in ROOT.glob('*/*/' + tool.BUNDLE_FILE))


def _derived(tmp_path):
    rows, native = [], []
    for bundle in BUNDLES:
        document = json.loads((bundle / tool.BUNDLE_FILE).read_bytes())
        row, _ = tool.review(bundle, producers={document['producer_key']: document['producer']})
        rows.append(row)
        if row['producer_key'] == 'native_input':
            candidate, raw = tool.native_input_candidate(bundle, row)
            tool.validate_native_input_candidate(candidate, raw, tmp_path / ('scratch-' + row['version']))
            native.append({'row': candidate, 'evidence_file': candidate['evidence_file'], 'evidence': raw.decode()})
    return rows, native


def test_bundles_are_the_eight_ready_bundles_of_the_run():
    assert [str(bundle.relative_to(ROOT)) for bundle in BUNDLES] == [
        f'{version}/{key}' for version in ('0.30.0', '0.31.0')
        for key in ('native_input', 'runner_consumption', 'sampling_limits', 'v1_kernel_graph')]


def test_live_registries_hold_exactly_the_rows_the_review_derives(tmp_path):
    rows, native = _derived(tmp_path)
    live_rows = json.loads(registry.REGISTRY.read_bytes())['rows']
    live_native = json.loads(qualification.QUALIFICATIONS.read_bytes())['qualifications']
    missing_rows = [row for row in rows if row not in live_rows]
    missing_native = [item for item in native if item['row'] not in live_native
                      or not (qualification.ASSETS / item['evidence_file']).is_file()
                      or (qualification.ASSETS / item['evidence_file']).read_text() != item['evidence']]
    if missing_rows or missing_native:
        print('DERIVED_REGISTRATION\t' + canonical_json({'rows': rows, 'native_input_qualifications': native}).decode())
    assert missing_rows == [] and missing_native == []
    for row in rows:
        registry.validate_row(row)
