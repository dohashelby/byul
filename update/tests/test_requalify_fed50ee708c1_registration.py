"""runner_consumption registration rows of requalify-fed50ee708c1 (2026-12-15, source manifest b6299558).

The 0.33 REQ-17 `KVCacheManager.get_computed_blocks` row in `vllm_observer_release_rows.json`
(2026-12-08 decision: added with the next REQ-10 re-registration) changes the runner_consumption
producer identity (409d849f -> d8b104c6), so the registered 0.30.0/0.31.0 REQ-10 rows of
requalify-e861976d3e6a stop matching. This run re-qualified that producer on both images: both
positive cases and both negative controls passed on each version.

Only the two runner_consumption bundles are copied verbatim. The other producers of the run kept
their registered identities (native_input 6e606ecf, sampling_limits 7e8ed313, v1_kernel_graph
97a9688a), and the registry refuses a second row of the same producer, identity and image. The run's
own verdict is FAILED only for its separate REQ-08·09 projection boot (reused_input cases), which
registers nothing here.

The unchanged review tool derives the rows; the live registry must hold exactly those rows. Rows are
never written by hand: when a live row is missing the test fails and prints the derived document
(`DERIVED_REGISTRATION`), which a reviewed commit copies. The older rows stay as history.
"""
from __future__ import annotations

import json
from pathlib import Path

from guard.executors import stock_producer_registration as registry
from guard.models import canonical_json
from tools import producer_requalification as tool

ROOT = Path(__file__).parent / 'fixtures' / 'requalify-fed50ee708c1'
BUNDLES = sorted(path.parent for path in ROOT.glob('*/*/' + tool.BUNDLE_FILE))


def _derived():
    rows = []
    for bundle in BUNDLES:
        document = json.loads((bundle / tool.BUNDLE_FILE).read_bytes())
        row, _ = tool.review(bundle, producers={document['producer_key']: document['producer']})
        rows.append(row)
    return rows


def test_bundles_are_the_two_runner_consumption_bundles_of_the_run():
    assert [str(bundle.relative_to(ROOT)) for bundle in BUNDLES] == [
        '0.30.0/runner_consumption', '0.31.0/runner_consumption']


def test_bundles_carry_a_new_runner_consumption_identity():
    previous = {row['producer']['source_sha256'] for row in json.loads(registry.REGISTRY.read_bytes())['rows']
                if row['producer_key'] == 'runner_consumption'
                and row['producer']['source_sha256'].startswith('409d849f')}
    assert previous, 'the requalify-e861976d3e6a runner_consumption rows stay as history'
    for bundle in BUNDLES:
        document = json.loads((bundle / tool.BUNDLE_FILE).read_bytes())
        assert document['producer_key'] == 'runner_consumption'
        assert document['producer']['source_sha256'].startswith('d8b104c6')


def test_live_registry_holds_exactly_the_rows_the_review_derives():
    rows = _derived()
    live_rows = json.loads(registry.REGISTRY.read_bytes())['rows']
    missing_rows = [row for row in rows if row not in live_rows]
    if missing_rows:
        print('DERIVED_REGISTRATION\t' + canonical_json({'rows': rows}).decode())
    assert missing_rows == []
    for row in rows:
        registry.validate_row(row)
