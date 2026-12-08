"""REQ-08·09 원래 거부 지점 행(`adapters/assets/native_input_rejection_profiles.json`)을 고정 자료 bytes로 만든다.

입력은 두 가지뿐이다.
1. 검토 기록(`docs/dev-1/native-input-rejection-031-source-review.json`)의 `cases`: 사례마다 모듈, 함수,
   거부 `raise`를 고르는 조건식(`guard`), 의미. 사람이 검토한 값이며 digest·줄·offset은 없다.
2. `tests/fixtures/vllm-<version>/<path>.txt`: 이미지에서 꺼낸 설치 파일 bytes와 PROVENANCE.json 기록.

source_sha256·body_code_sha256·source_line·code_offset은 모두 이 도구가 계산한다.
- body_code_sha256: `native_input_profile_row.body_digests`(실행 시 대조와 같은 계산).
- source_line: `point` 안에서 `guard`와 같은 조건식을 가진 유일한 `if`의 본문에 바로 있는 유일한 `raise` 문의 줄.
- code_offset: `point`의 compile 결과에서 그 줄의 유일한 RAISE_VARARGS 명령 offset
  (`dis.get_instructions(show_caches=True)`, 관측기가 기록하는 traceback `tb_lasti`와 같은 값).
바이트코드가 인터프리터에 묶이므로 행의 `runtime`(cpython-3.12.3)과 다른 인터프리터에서는
`NATIVE_INPUT_RUNTIME_UNAVAILABLE`로 거부한다.

이 도구는 assets에 쓰지 않는다. 행 추가는 CI가 낸 출력을 검토한 뒤 따로 한다.
엔진을 import하거나 실행하지 않는다. 로컬 Mac에서는 실행하지 않고 CI·원격에서 실행한다.

예:
  uv run python -m tools.native_input_rejection_row --version 0.31.0
"""
from __future__ import annotations

import argparse
import ast
import dis
import hashlib
import json
from pathlib import Path
import sys

from guard.adapters import vllm_rank_ipc_sources as sources
from tools import native_input_profile_row as rows

UPDATE = Path(__file__).resolve().parents[1]
REVIEW = UPDATE / 'docs/dev-1/native-input-rejection-031-source-review.json'
FIXTURES = rows.FIXTURES
REVIEW_SCHEMA = 'guard-native-input-rejection-source-review/1'
_NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def load_review(path=REVIEW):
    review = json.loads(Path(path).read_bytes())
    if review.get('schema') != REVIEW_SCHEMA:
        raise ValueError('NATIVE_REJECTION_REVIEW_SCHEMA')
    return review


def module_path(module):
    return module.replace('.', '/') + '.py'


def function_node(tree, point):
    """모듈 최상위 함수 또는 클래스 메서드(qualname 두 단계까지)의 AST."""
    parts = point.split('.')
    for node in tree.body:
        if len(parts) == 1 and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == parts[0]:
            return node
        if len(parts) == 2 and isinstance(node, ast.ClassDef) and node.name == parts[0]:
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name == parts[1]:
                    return member
    raise KeyError(point)


def own_nodes(function):
    """함수 본문 노드(중첩 함수·클래스·lambda 안은 제외)."""
    stack, found = list(function.body), []
    while stack:
        node = stack.pop()
        found.append(node)
        if not isinstance(node, _NESTED):
            stack.extend(ast.iter_child_nodes(node))
    return found


def guarded_raise(function, guard):
    """`guard` 조건식의 유일한 if 본문에 바로 있는 유일한 raise 문. 없거나 여럿이면 ValueError."""
    branches = [n for n in own_nodes(function) if isinstance(n, ast.If) and ast.unparse(n.test) == guard]
    if len(branches) != 1:
        raise ValueError('NATIVE_REJECTION_GUARD_NOT_UNIQUE ' + guard)
    raises = [n for n in branches[0].body if isinstance(n, ast.Raise)]
    if len(raises) != 1:
        raise ValueError('NATIVE_REJECTION_RAISE_NOT_UNIQUE ' + guard)
    return branches[0], raises[0]


def raise_offset(code, line):
    """그 줄의 유일한 RAISE_VARARGS 명령 offset(인터프리터 바이트코드)."""
    found = [i.offset for i in dis.get_instructions(code, show_caches=True)
             if i.opname == 'RAISE_VARARGS' and i.positions is not None and i.positions.lineno == line]
    if len(found) != 1:
        raise ValueError(f'NATIVE_REJECTION_INSTRUCTION_NOT_UNIQUE {code.co_qualname}:{line}')
    return found[0]


def _checked_bytes(version, path, image, root):
    raw = rows.fixture_bytes(version, path, root=root)
    record = rows.fixture_record(version, path, root=root)
    if (record['source'] != path or record['sha256'] != hashlib.sha256(raw).hexdigest()
            or record.get('bytes', len(raw)) != len(raw) or record['image'] != image):
        raise ValueError('NATIVE_REJECTION_FIXTURE_PROVENANCE ' + path)
    return raw


def case_row(raw, case):
    path = module_path(case['source_module'])
    _, statement = guarded_raise(function_node(ast.parse(raw), case['point']), case['guard'])
    code = sources._codes(compile(raw, path, 'exec', dont_inherit=True, optimize=0))[case['point']]
    return {'source_module': case['source_module'], 'point': case['point'],
            'source_sha256': hashlib.sha256(raw).hexdigest(),
            'body_code_sha256': rows.body_digests(raw, path, [case['point']])[case['point']],
            'source_line': statement.lineno, 'code_offset': raise_offset(code, statement.lineno),
            'meaning': case['meaning']}


def derive_row(version, *, review=None, root=FIXTURES):
    review = load_review() if review is None else review
    # code_offset and body_code_sha256 depend on the interpreter's bytecode.
    if sys.implementation.name + '-' + '.'.join(map(str, sys.version_info[:3])) != review['profile']['runtime']:
        raise ValueError('NATIVE_INPUT_RUNTIME_UNAVAILABLE')
    image = review['versions'][version]['image']
    cases = {}
    for name, case in review['cases'].items():
        if case.get('site_meaning_holds') is not True:
            raise ValueError('NATIVE_REJECTION_SITE_MEANING_UNREVIEWED ' + name)
        cases[name] = case_row(_checked_bytes(version, module_path(case['source_module']), image, root), case)
    return {'engine': review['profile']['engine'], 'version': version, 'image': image,
            'runtime': review['profile']['runtime'], 'cases': cases}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--version', required=True)
    parser.add_argument('--review', type=Path, default=REVIEW)
    args = parser.parse_args(argv)
    row = derive_row(args.version, review=load_review(args.review))
    sys.stdout.write(json.dumps(row, indent=2, ensure_ascii=False) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
