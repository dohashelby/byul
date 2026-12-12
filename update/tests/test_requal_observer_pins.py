"""Recompute `adapters/assets/vllm_requal_observer_pins.json` from the installed-source fixtures.

Every row, definition span and span digest of the pin asset is derived from the exact image
bytes copied into `tests/fixtures/vllm-<version>/<path>.txt` (PROVENANCE.json names the
image and the export each copy came from). The review regions must cover every line that
differs between the 0.30.0 and 0.31.0 spans, and docstring/blank regions must really be
docstring or blank lines. Pinning implies no wrapping: the modules marked `wrapped` are
exactly the modules the two candidate observers target.
"""
import ast
import hashlib
import json
from pathlib import Path
import re

import pytest

from guard.adapters import vllm_sampling_limits_callback as limits_callback
from guard.adapters import vllm_v1_kernel_graph_callback as v1

FIXTURES = Path(__file__).parent / 'fixtures'
PINS = json.loads((Path(limits_callback.__file__).with_name('assets') / 'vllm_requal_observer_pins.json').read_bytes())
IMAGES = {'0.30.0': 'docker.io/vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40',
          '0.31.0': 'docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b'}
SIDES = {'0.30.0': 'baseline_lines', '0.31.0': 'candidate_lines'}
STAGE0 = ('vllm/v1/core/sched/utils.py', 'vllm/v1/sample/logits_processor/builtin.py', 'vllm/sampling_params.py',
          'vllm/v1/worker/block_table.py', 'vllm/compilation/cuda_graph.py', 'vllm/v1/cudagraph_dispatcher.py',
          'vllm/forward_context.py')
REVIEWER = 'Claude / B 검토 면제(사용자 결정 5, 2026-11-12)'
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_LINE = re.compile(r"[^\n]*\n|[^\n]+\Z")  # \n-only numbering, as the tokenizer numbers these files
POINTS = [(module, point) for module, entry in PINS['modules'].items() for point in entry['points']]


def _source(version, path):
    raw = (FIXTURES / f'vllm-{version}' / (path + '.txt')).read_bytes()
    return raw, raw.decode('utf-8')


def _scopes(tree):
    """Every function and class by qualified name (definitions inside if/try bodies keep the path)."""
    out = {}

    def walk(body, prefix):
        for node in body:
            if isinstance(node, _SCOPES):
                out[prefix + node.name] = node
                walk(node.body, prefix + node.name + '.')
            else:
                for field in ('body', 'orelse', 'finalbody', 'handlers'):
                    inner = getattr(node, field, None)
                    if isinstance(inner, list):
                        walk([n for n in inner if isinstance(n, ast.AST)], prefix)
    walk(tree.body, '')
    return out


def _span(node):
    return min([node.lineno] + [d.lineno for d in node.decorator_list]), node.end_lineno


def _docstring_lines(tree):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, *_SCOPES)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                found.update(range(first.lineno, first.end_lineno + 1))
    return found


def test_header_and_review_record():
    assert PINS['schema'] == 'guard-requal-observer-pins/1'
    assert 'pending' not in PINS
    review = PINS['review']
    assert review['reviewer'] == REVIEWER and review['reviewed_at'] == '2026-12-05'
    assert {v: s['image'] for v, s in review['sources'].items()} == IMAGES
    assert {e['path'] for e in PINS['modules'].values()} >= set(STAGE0)


@pytest.mark.parametrize('module', sorted(PINS['modules']))
def test_rows_are_the_fixture_bytes(module):
    entry = PINS['modules'][module]
    assert entry['path'] == module.replace('.', '/') + '.py'
    assert [(row['version'], row['image']) for row in entry['rows']] == list(IMAGES.items())
    for row in entry['rows']:
        raw, _ = _source(row['version'], entry['path'])
        assert row['sha256'] == hashlib.sha256(raw).hexdigest() and row['size'] == len(raw)
        provenance = json.loads((FIXTURES / f"vllm-{row['version']}" / 'PROVENANCE.json').read_bytes())['files']
        record = provenance.get(entry['path'] + '.txt')
        if record is not None:  # The 0.30.0 core/runner copies predate per-file image records.
            assert record['source'] == entry['path'] and record['sha256'] == row['sha256']
        if entry['path'] in STAGE0:
            assert record['image'] == row['image'] and record['bytes'] == row['size']
            assert PINS['review']['sources'][row['version']]['export_sha256'] in record['provenance']


@pytest.mark.parametrize('module,point', POINTS, ids=[f"{m}:{p['qualname']}" for m, p in POINTS])
def test_point_spans_digests_and_review_regions(module, point):
    entry = PINS['modules'][module]
    kept = {}
    for version, side in SIDES.items():
        _, text = _source(version, entry['path'])
        tree = ast.parse(text)
        node = _scopes(tree).get(point['qualname'])
        assert node is not None, f"{point['qualname']} missing in {version}"
        start, end = _span(node)
        assert point['span'][version] == [start, end]
        lines = _LINE.findall(text)
        assert point['span_sha256'][version] == hashlib.sha256(''.join(lines[start - 1:end]).encode()).hexdigest()
        docstrings = _docstring_lines(tree)
        dropped = set()
        for region in point['review']['regions']:
            assert region['judgment'] == 'non_affecting' and region['change'] and region['reasoning']
            assert region['kind'] in ('docstring', 'blank', 'code')
            if region[side] is None:
                continue
            first, last = region[side]
            assert start <= first <= last <= end
            covered = set(range(first, last + 1))
            if region['kind'] == 'docstring':
                assert covered <= docstrings
            elif region['kind'] == 'blank':
                assert all(not lines[n - 1].strip() for n in covered)
            dropped |= covered
        kept[version] = [lines[n - 1] for n in range(start, end + 1) if n not in dropped]
    review = point['review']
    same = point['span_sha256']['0.30.0'] == point['span_sha256']['0.31.0']
    assert review['same_text'] is same and (review['regions'] == []) is same
    # The regions name every differing line: what is left is identical on both sides.
    assert kept['0.30.0'] == kept['0.31.0']
    assert review['observer_meaning_holds'] is True and review['reasoning']


# Outside files the review text cites by SHA-256 and line (copied from the same pre-boot exports).
CITATIONS = [
    # (version, path, sha256, line, text the line contains)
    ('0.30.0', 'vllm/v1/core/sched/scheduler.py', 'c1db45f3bbad3a875dd8638331b8870c4380ac1ab4734265ba5c863833a82884',
     55, 'from vllm.v1.core.sched.utils import check_stop, remove_all'),
    ('0.30.0', 'vllm/v1/core/sched/scheduler.py', 'c1db45f3bbad3a875dd8638331b8870c4380ac1ab4734265ba5c863833a82884',
     2360, 'stopped = check_stop(request, self.max_model_len)'),
    ('0.31.0', 'vllm/v1/core/sched/scheduler.py', 'f820bee4f42b878b262a30f3728a97d7413477b2a277748e20f2528ac2ec2f2a',
     55, 'from vllm.v1.core.sched.utils import check_stop, remove_all'),
    ('0.31.0', 'vllm/v1/core/sched/scheduler.py', 'f820bee4f42b878b262a30f3728a97d7413477b2a277748e20f2528ac2ec2f2a',
     2447, 'stopped = check_stop(request, self.max_model_len)'),
    ('0.31.0', 'vllm/v1/engine/input_processor.py', 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b',
     93, 'def _build_logits_processors_params_validator('),
    ('0.31.0', 'vllm/v1/engine/input_processor.py', 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b',
     113, 'return partial(validate_logits_processors_parameters, custom_logitsprocs)'),
    ('0.31.0', 'vllm/v1/engine/input_processor.py', 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b',
     128, 'params.verify('),
    ('0.31.0', 'vllm/v1/engine/input_processor.py', 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b',
     134, 'if params.prompt_logprob_token_ids is not None:'),
    ('0.31.0', 'vllm/v1/engine/input_processor.py', 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b',
     135, 'if not self.vllm_config.use_v2_model_runner:'),
    ('0.31.0', 'vllm/v1/engine/input_processor.py', 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b',
     140, ')'),
    ('0.31.0', 'vllm/v1/engine/input_processor.py', 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b',
     148, 'self.validate_logits_processors_params(params)'),
]


@pytest.mark.parametrize('version,path,sha256,line,text', CITATIONS)
def test_cited_outside_lines_are_the_fixture_bytes(version, path, sha256, line, text):
    raw, decoded = _source(version, path)
    assert hashlib.sha256(raw).hexdigest() == sha256
    record = json.loads((FIXTURES / f'vllm-{version}' / 'PROVENANCE.json').read_bytes())['files'][path + '.txt']
    assert (record['source'], record['sha256'], record['bytes'], record['image']) == (path, sha256, len(raw), IMAGES[version])
    assert PINS['review']['sources'][version]['export_sha256'] in record['provenance']
    assert _LINE.findall(decoded)[line - 1].strip() == text
    assert sha256 in json.dumps(PINS, ensure_ascii=False)  # the review cites exactly these bytes


def test_pinning_wraps_nothing_new():
    wrapped = {module: tuple(p['qualname'] for p in entry['points'])
               for module, entry in PINS['modules'].items() if entry['observer_use'] == 'wrapped'}
    targets = {}
    for observer in (limits_callback.SamplingLimitsObserver, v1.V1KernelGraphObserver):
        for module, points in observer.targets.items():
            targets[module] = targets.get(module, ()) + tuple(points)
    assert wrapped == targets
    assert {e['observer_use'] for m, e in PINS['modules'].items() if m not in targets} <= {'read', 'not_wrapped'}
    # The forward context is the one stage-0 module an observer reads (attributes only).
    assert PINS['modules']['vllm.forward_context']['observer_use'] == 'read'
    assert v1.SOURCES[v1.RUNNER] == tuple(r['sha256'] for r in PINS['modules'][v1.RUNNER]['rows'])
    assert limits_callback.SOURCES[limits_callback.CORE] == tuple(
        r['sha256'] for r in PINS['modules'][limits_callback.CORE]['rows'])
