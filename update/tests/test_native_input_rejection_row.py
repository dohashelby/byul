"""REQ-08·09 원래 거부 지점 행을 고정 자료 bytes에서 다시 만든다(`tools/native_input_rejection_row.py`).

- 0.30.0(대조군): 고정 자료로 만든 행이 커밋된 행과 정확히 같아야 한다.
- 0.31.0: 커밋된 행이 있으면 만든 행과 같아야 한다. 없으면 만든 JSON 행 전체를 실패 메시지에 싣고 실패한다
  (손으로 값을 쓰지 않고 CI 출력에서 행을 옮긴다).
- 검토 기록(`docs/dev-1/native-input-rejection-031-source-review.json`)의 사례·의미는 0.30.0 행과 같고,
  검토 기록의 주장(조건식으로 고른 raise가 두 판본에 하나씩 있음, 같은 예외 식, 함수 raise 개수, 함수 본문 동일 여부)은
  두 판본 고정 자료 텍스트로 확인한다.
- 만든 행의 body_code_sha256은 같은 이미지의 native-input 관측 행(`vllm_native_input_profiles.json`)과 같아야 한다.
엔진을 import하거나 실행하지 않는다.
"""
import ast
from hashlib import sha256
import json

from guard.adapters import vllm_native_input_profiles as observation
from guard.adapters import vllm_native_input_rejection as projection
from tools import native_input_profile_row as profile_tool
from tools import native_input_rejection_row as tool

REVIEW = tool.load_review()
REVIEWER = 'Claude / B 검토 면제(사용자 결정 5, 2026-11-12)'
BASELINE, CANDIDATE = '0.30.0', '0.31.0'
COMMITTED = json.loads(projection.PROFILES.read_bytes())['profiles']
VERSIONS = (BASELINE, CANDIDATE)


def _committed(version):
    image = REVIEW['versions'][version]['image']
    found = [row for row in COMMITTED if row['image'] == image]
    assert len(found) <= 1
    return found[0] if found else None


def _text(version, case):
    return profile_tool.fixture_bytes(version, tool.module_path(case['source_module'])).decode('utf-8')


def _function(version, case):
    return tool.function_node(ast.parse(_text(version, case)), case['point'])


def _site(version, case):
    return tool.guarded_raise(_function(version, case), case['guard'])


def test_review_record_cases_are_the_committed_baseline_cases():
    assert REVIEW['schema'] == 'guard-native-input-rejection-source-review/1'
    assert REVIEW['reviewer'] == REVIEWER and REVIEW['reviewed_at'] and REVIEW['site_rule']
    baseline = _committed(BASELINE)
    assert baseline is not None
    assert REVIEW['profile']['engine'] == baseline['engine'] and REVIEW['profile']['runtime'] == baseline['runtime']
    assert REVIEW['versions'] == profile_tool.load_review()['versions']
    assert REVIEW['profile']['validation_exception'] == profile_tool.load_review()['profile']['validation_exception']
    assert set(REVIEW['cases']) == set(baseline['cases'])
    for name, case in REVIEW['cases'].items():
        assert {k: case[k] for k in ('source_module', 'point', 'meaning')} == {
            k: baseline['cases'][name][k] for k in ('source_module', 'point', 'meaning')}
        assert case['site_meaning_holds'] is True and case['reasoning']
        assert bool(case['change']) is not case['same_function_text']


def test_rejection_functions_are_pinned_by_the_observation_review():
    """원래 거부 함수는 관측 프로파일이 hook하는 input-validator다."""
    spec = profile_tool.load_review()['spec']
    for case in REVIEW['cases'].values():
        entry = spec[case['source_module']]
        assert entry['path'] == tool.module_path(case['source_module'])
        assert entry['hooks'][case['point']] == {'kind': 'input-validator'}


def test_fixture_bytes_match_provenance():
    for version in VERSIONS:
        for case in REVIEW['cases'].values():
            path = tool.module_path(case['source_module'])
            raw = profile_tool.fixture_bytes(version, path)
            record = profile_tool.fixture_record(version, path)
            assert record['source'] == path and record['sha256'] == sha256(raw).hexdigest()
            assert record.get('bytes', len(raw)) == len(raw) and record['image'] == REVIEW['versions'][version]['image']


def test_review_site_claims_are_the_fixture_text():
    exception = REVIEW['profile']['validation_exception']
    for name, case in REVIEW['cases'].items():
        texts, sites = [], []
        for version in VERSIONS:
            text = _text(version, case)
            tree = ast.parse(text)
            # The raised name is the validation exception class the observer classifies.
            assert any(isinstance(n, ast.ImportFrom) and n.module == exception['module']
                       and any(a.name == exception['class'] and a.asname is None for a in n.names)
                       for n in tree.body), (version, name)
            function = tool.function_node(tree, case['point'])
            branch, statement = tool.guarded_raise(function, case['guard'])
            call = statement.exc
            assert isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == exception['class']
            assert statement.cause is None
            keywords = {k.arg: k.value for k in call.keywords}
            if case['parameter'] is None:
                assert 'parameter' not in keywords
            else:
                assert isinstance(keywords['parameter'], ast.Constant) and keywords['parameter'].value == case['parameter']
            raises = [n for n in tool.own_nodes(function) if isinstance(n, ast.Raise)]
            assert len(raises) == case['function_raise_count'][version], (version, name)
            texts.append(ast.get_source_segment(text, function))
            sites.append((ast.dump(branch.test), ast.dump(statement)))
        assert (texts[0] == texts[1]) is case['same_function_text'], name
        assert (sites[0] == sites[1]) is case['same_guarded_raise'], name


def test_baseline_derivation_reproduces_the_committed_row():
    assert tool.derive_row(BASELINE, review=REVIEW) == _committed(BASELINE)


def test_candidate_row_is_committed_exactly_as_derived():
    derived = tool.derive_row(CANDIDATE, review=REVIEW)
    committed = _committed(CANDIDATE)
    assert committed is not None, ('0.31.0 native rejection-site row is absent; derived from the fixture bytes '
                                   '(append to profiles in adapters/assets/native_input_rejection_profiles.json):\n'
                                   + json.dumps(derived, indent=2, ensure_ascii=False))
    assert committed == derived, 'committed 0.31.0 row differs from the derivation:\n' + json.dumps(
        derived, indent=2, ensure_ascii=False)


def test_derived_sites_are_raise_statements_of_the_fixture_text():
    for version in VERSIONS:
        derived = tool.derive_row(version, review=REVIEW)
        for name, case in REVIEW['cases'].items():
            _, statement = _site(version, case)
            assert derived['cases'][name]['source_line'] == statement.lineno
            assert derived['cases'][name]['source_sha256'] == sha256(
                profile_tool.fixture_bytes(version, tool.module_path(case['source_module']))).hexdigest()


def test_derived_body_digests_equal_the_observation_profile_of_the_same_image():
    for version in VERSIONS:
        derived = tool.derive_row(version, review=REVIEW)
        selected = observation.select(derived['image'], runtime=derived['runtime'])
        for case in derived['cases'].values():
            pin = selected['sources'][case['source_module']]
            assert pin['sha256'] == case['source_sha256']
            assert pin['body_code_sha256'][case['point']] == case['body_code_sha256']


def test_derived_candidate_row_is_selectable(tmp_path, monkeypatch):
    rows = [row for row in COMMITTED if row['image'] != REVIEW['versions'][CANDIDATE]['image']]
    derived = tool.derive_row(CANDIDATE, review=REVIEW)
    asset = tmp_path / 'native_input_rejection_profiles.json'
    asset.write_text(json.dumps({'schema': 'guard-native-input-original-rejection-sites/1', 'profiles': [*rows, derived]}))
    monkeypatch.setattr(projection, 'PROFILES', asset)
    assert projection.profile('vllm', CANDIDATE, derived['image']) == derived
    assert projection.profile('vllm', BASELINE, REVIEW['versions'][BASELINE]['image']) == _committed(BASELINE)
