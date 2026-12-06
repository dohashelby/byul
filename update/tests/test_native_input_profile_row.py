"""REQ-08 native-input 프로파일 행을 고정 자료 bytes에서 다시 만든다(`tools/native_input_profile_row.py`).

- 0.30.0(대조군): 고정 자료로 만든 행이 커밋된 행과 정확히 같아야 한다.
- 0.31.0: 커밋된 행이 있으면 만든 행과 같아야 한다. 없으면 만든 JSON 행 전체를 실패 메시지에 싣고 실패한다
  (손으로 값을 쓰지 않고 CI 출력에서 행을 옮긴다).
- 검토 기록(`docs/dev-1/native-input-031-source-review.json`)의 spec은 0.30.0 행의 함수·hook과 같고,
  모든 함수가 두 판본 소스에 있으며 hook 서명(raw_request·scope owner, 동기/비동기)이 유지된다.
- 0.31.0에는 설치 소스 archive가 없다. 만든 행은 archive_sha256을 두지 않고 source_capture에 export SHA를 적는다.
엔진을 import하거나 실행하지 않는다.
"""
import ast
from hashlib import sha256
import json
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import vllm_native_input_observer as sensor
from guard.adapters import vllm_native_input_profiles as profiles
from guard.adapters import vllm_rank_ipc_sources as sources
from guard.collectors import native_input as collector
from tools import native_input_profile_row as tool
from tools import verify_req10_consumption as reviewed

FIXTURES = Path(__file__).parent / 'fixtures'
REVIEW = tool.load_review()
REVIEWER = 'Claude / B 검토 면제(사용자 결정 5, 2026-11-12)'
BASELINE, CANDIDATE = '0.30.0', '0.31.0'
COMMITTED = json.loads(profiles.PROFILES.read_bytes())['profiles']
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _committed(version):
    rows = [row for row in COMMITTED if row['image'] == REVIEW['versions'][version]['image']]
    assert len(rows) <= 1
    return rows[0] if rows else None


def _definitions(text):
    """모듈 최상위 함수와 클래스 메서드만(qualname 두 단계까지)."""
    found = {}
    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found[node.name] = node
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found[node.name + '.' + member.name] = member
    return found


def _yields(node):
    """중첩 함수·클래스 밖의 yield가 있는지(있으면 async generator)."""
    stack = list(node.body)
    while stack:
        item = stack.pop()
        if isinstance(item, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(item, (*_SCOPES, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(item))
    return False


def _text(version, path):
    return tool.fixture_bytes(version, path).decode('utf-8')


def test_review_record_spec_is_the_committed_baseline_structure():
    assert REVIEW['schema'] == 'guard-native-input-source-review/1'
    assert REVIEW['reviewer'] == REVIEWER and REVIEW['reviewed_at']
    baseline = _committed(BASELINE)
    assert baseline is not None
    assert REVIEW['spec'] == {name: {'path': pin['path'], 'functions': pin['functions'], 'hooks': pin['hooks']}
                              for name, pin in baseline['sources'].items()}
    assert REVIEW['profile'] == {'id': baseline['id'], 'runtime': baseline['runtime'],
                                 'validation_exception': baseline['validation_exception']}
    points = {f'{name}:{point}' for name, entry in REVIEW['spec'].items() for point in entry['functions']}
    assert set(REVIEW['functions']) == points
    for note in REVIEW['functions'].values():
        assert note['observer_meaning_holds'] is True and note['reasoning']
        assert bool(note['change']) is not note['same_text']


@pytest.mark.parametrize('version', [BASELINE, CANDIDATE])
def test_fixture_bytes_match_provenance_and_paths(version):
    for name, entry in REVIEW['spec'].items():
        assert entry['path'] == name.replace('.', '/') + '.py'
        raw = tool.fixture_bytes(version, entry['path'])
        record = tool.fixture_record(version, entry['path'])
        assert record['source'] == entry['path'] and record['sha256'] == sha256(raw).hexdigest()
        assert record.get('bytes', len(raw)) == len(raw) and record['image'] == REVIEW['versions'][version]['image']
    uvicorn = [e['path'] for e in REVIEW['spec'].values() if e['path'].startswith('uvicorn/')]
    if version == CANDIDATE and uvicorn:
        license_bytes = (FIXTURES / 'vllm-0.31.0/uvicorn/LICENSE.md').read_bytes()
        upstream = json.loads((FIXTURES / 'uvicorn-054/UPSTREAM.json').read_bytes())
        assert sha256(license_bytes).hexdigest() == upstream['license_sha256']
        for path in uvicorn:  # the installed bytes are the uvicorn 0.54.0 tag bytes
            assert upstream['files'][path]['sha256'] == sha256(tool.fixture_bytes(version, path)).hexdigest()


@pytest.mark.parametrize('version', [BASELINE, CANDIDATE])
def test_every_function_exists_and_hook_signatures_hold(version):
    for name, entry in REVIEW['spec'].items():
        found = _definitions(_text(version, entry['path']))
        for point in entry['functions']:
            assert point in found, f'{version} {entry["path"]}: {point} missing'
        for point, hook in entry['hooks'].items():
            node = found[point]
            names = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
            if hook['kind'] == 'http-handler':
                assert isinstance(node, ast.AsyncFunctionDef) and not _yields(node)
                argument = hook.get('scope_owner_argument', hook.get('raw_request_argument'))
                assert argument in names, (version, point, names)
                if 'scope_owner_argument' in hook:
                    assert names[0] == hook['scope_owner_argument']
                assert set(hook['paths']) <= {'/v1/completions', '/v1/chat/completions'}
            else:
                assert hook == {'kind': 'input-validator'}
                assert isinstance(node, ast.FunctionDef) and not _yields(node)
    exception = REVIEW['profile']['validation_exception']
    module = REVIEW['spec'][exception['module']]
    assert any(isinstance(n, ast.ClassDef) and n.name == exception['class']
               for n in ast.parse(_text(version, module['path'])).body)


def test_review_same_text_claims_are_the_fixture_text():
    for key, note in REVIEW['functions'].items():
        name, point = key.split(':')
        path = REVIEW['spec'][name]['path']
        spans = []
        for version in (BASELINE, CANDIDATE):
            text = _text(version, path)
            spans.append(ast.get_source_segment(text, _definitions(text)[point]))
        assert (spans[0] == spans[1]) is note['same_text'], key


def test_baseline_derivation_reproduces_the_committed_row():
    derived = tool.derive_row(BASELINE, review=REVIEW)
    assert derived == _committed(BASELINE)
    assert 'source_capture' not in derived and len(derived['archive_sha256']) == 64


def test_candidate_row_is_committed_exactly_as_derived():
    derived = tool.derive_row(CANDIDATE, review=REVIEW)
    # No installed-source archive exists for this image: no archive_sha256, the exports are named instead.
    assert 'archive_sha256' not in derived
    capture = derived['source_capture']
    assert capture['schema'] == 'byul-image-sources/1' and capture['archive'] is None
    assert capture['export_sha256'] and capture['export_sha256'] == sorted(set(capture['export_sha256']))
    committed = _committed(CANDIDATE)
    assert committed is not None, ('0.31.0 native-input profile row is absent; derived from the fixture bytes '
                                   '(append to profiles in adapters/assets/vllm_native_input_profiles.json):\n'
                                   + json.dumps(derived, indent=2, ensure_ascii=False))
    assert committed == derived, 'committed 0.31.0 row differs from the derivation:\n' + json.dumps(
        derived, indent=2, ensure_ascii=False)


def test_every_committed_row_names_exactly_one_source_origin():
    for row in COMMITTED:
        assert ('archive_sha256' in row) is not ('source_capture' in row), row['image']


def test_derived_candidate_row_is_selectable_and_prepares(tmp_path, monkeypatch):
    rows = [row for row in COMMITTED if row['image'] != REVIEW['versions'][CANDIDATE]['image']]
    derived = tool.derive_row(CANDIDATE, review=REVIEW)
    asset = tmp_path / 'profiles.json'
    asset.write_text(json.dumps({'schema': 'guard-native-input-source-candidates/1', 'profiles': [*rows, derived]}))
    monkeypatch.setattr(profiles, 'PROFILES', asset)
    image = REVIEW['versions'][CANDIDATE]['image']
    assert profiles.select(image, runtime='cpython-3.12.3') == derived
    assert profiles.select(REVIEW['versions'][BASELINE]['image'], runtime='cpython-3.12.3') == _committed(BASELINE)
    monkeypatch.setattr(reviewed, 'verify', lambda path: {'reviewed_common_commit': 'a' * 64})
    manifest = collector.prepare(tmp_path / 'prepared', image=image, repository=tmp_path / 'EXAMPLE_repository')
    assert manifest['image'] == image and manifest['profile'] == derived['id']


def test_derived_candidate_digests_match_the_observer_check(monkeypatch):
    """관측기 attach가 0.31.0 고정 자료 함수 code를 만든 행으로 받아들인다(hook 종류 포함)."""
    profile = tool.derive_row(CANDIDATE, review=REVIEW)
    if sys.implementation.name + '-' + '.'.join(map(str, sys.version_info[:3])) != profile['runtime']:
        with pytest.raises(ValueError, match='NATIVE_INPUT_RUNTIME_UNAVAILABLE'):
            sensor.NativeInputObserver(profile, b'K' * 32, lambda row: None)
        return
    observer = sensor.NativeInputObserver(profile, b'K' * 32, lambda row: None)
    root = FIXTURES / 'vllm-0.31.0'
    for name, pin in profile['sources'].items():
        path = root / (pin['path'] + '.txt')
        raw = path.read_bytes()
        module = types.ModuleType(name)
        module.__file__ = str(path)
        compiled = compile(raw, str(path), 'exec', dont_inherit=True, optimize=0)
        if name == profile['validation_exception']['module']:
            exec(compiled, vars(module))
        else:
            codes = sources._codes(compiled)
            classes, cells = {}, {}
            for point in pin['functions']:
                code = codes[point]
                parts = point.split('.')
                assert code.co_freevars in ((), ('__class__',))
                closure = None
                if code.co_freevars:
                    cells.setdefault(parts[0], types.CellType())
                    closure = (cells[parts[0]],)
                function = types.FunctionType(code, vars(module), parts[-1], closure=closure)
                if len(parts) == 1:
                    setattr(module, point, function)
                else:
                    classes.setdefault(parts[0], {})[parts[1]] = function
            for owner, methods in classes.items():
                setattr(module, owner, type(owner, (), methods))
            for owner, cell in cells.items():
                cell.cell_contents = vars(module)[owner]
        monkeypatch.setitem(sys.modules, name, module)
        observer.attach(module)
