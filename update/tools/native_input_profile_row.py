"""REQ-08 native-input 프로파일 행(`adapters/assets/vllm_native_input_profiles.json`)을 고정 자료 bytes로 만든다.

입력은 두 가지뿐이다.
1. 검토 기록(`docs/dev-1/native-input-031-source-review.json`)의 `spec`: 모듈마다 경로, 본문을 고정할
   함수, hook 종류. 사람이 검토한 값이며 digest는 없다.
2. `tests/fixtures/vllm-<version>/<path>.txt`: 이미지에서 꺼낸 설치 파일 bytes와 PROVENANCE.json 기록.

bytes·sha256·body_code_sha256은 모두 이 도구가 계산한다. body_code_sha256은 실행 시 대조
(`adapters/vllm_rank_ipc_sources._qualified`, `vllm_native_input_observer._checked`)와 같은 함수로 낸다:
`compile(raw, path, 'exec', dont_inherit=True, optimize=0)` → `_codes` → `code_digest(relative_code(code, path))`.
바이트코드가 인터프리터에 묶이므로 행의 `runtime`(cpython-3.12.3)과 같은 인터프리터에서만 의미가 있다.
다른 인터프리터에서는 `NATIVE_INPUT_RUNTIME_UNAVAILABLE`로 거부한다(로컬 `uv run`이 다른 3.12.x를 고를 수 있다).

`archive_sha256`은 고정한 파일 모두가 한 설치 소스 archive에서 나왔다고 PROVENANCE가 적을 때만 넣는다.
단일 파일 export(`byul-image-sources/1`)에서 온 판본은 그 필드를 두지 않고 `source_capture`에 export SHA를 적는다.

이 도구는 assets에 쓰지 않는다. 행 추가는 CI가 낸 출력을 검토한 뒤 따로 한다.
엔진을 import하거나 실행하지 않는다. 로컬 Mac에서는 실행하지 않고 CI·원격에서 실행한다.

예:
  uv run python -m tools.native_input_profile_row --version 0.31.0
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

from guard.adapters import vllm_rank_ipc_sources as sources

UPDATE = Path(__file__).resolve().parents[1]
REVIEW = UPDATE / 'docs/dev-1/native-input-031-source-review.json'
FIXTURES = UPDATE / 'tests/fixtures'
REVIEW_SCHEMA = 'guard-native-input-source-review/1'
CAPTURE_SCHEMA = 'byul-image-sources/1'
_ARCHIVE = re.compile(r'installed (?:Python )?source archive;? SHA256 ([0-9a-f]{64})')
_EXPORT = re.compile(r'image-sources\.json byul-image-sources/1, .*export SHA256 ([0-9a-f]{64})')


def load_review(path=REVIEW):
    review = json.loads(Path(path).read_bytes())
    if review.get('schema') != REVIEW_SCHEMA:
        raise ValueError('NATIVE_INPUT_REVIEW_SCHEMA')
    return review


def fixture_bytes(version, path, *, root=FIXTURES):
    return (Path(root) / f'vllm-{version}' / (path + '.txt')).read_bytes()


def fixture_record(version, path, *, root=FIXTURES):
    return json.loads((Path(root) / f'vllm-{version}' / 'PROVENANCE.json').read_bytes())['files'][path + '.txt']


def body_digests(raw, path, functions):
    """실행 시 대조와 같은 계산. 함수가 소스에 없으면 KeyError."""
    codes = sources._codes(compile(raw, path, 'exec', dont_inherit=True, optimize=0))
    return {name: sources.code_digest(sources.relative_code(codes[name], path)) for name in functions}


def source_pin(raw, entry):
    """한 모듈의 sources 항목. 키 순서는 커밋된 행과 같다."""
    return {'path': entry['path'], 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'functions': list(entry['functions']),
            'body_code_sha256': body_digests(raw, entry['path'], entry['functions']),
            'hooks': deepcopy(entry['hooks'])}


def _origin(version, spec, image, root):
    """PROVENANCE가 적은 출처: ('archive', sha) 하나 또는 ('export', [sha...])."""
    archives, exports = set(), set()
    for entry in spec.values():
        raw = fixture_bytes(version, entry['path'], root=root)
        record = fixture_record(version, entry['path'], root=root)
        if (record['source'] != entry['path'] or record['sha256'] != hashlib.sha256(raw).hexdigest()
                or record.get('bytes', len(raw)) != len(raw) or record['image'] != image):
            raise ValueError('NATIVE_INPUT_FIXTURE_PROVENANCE ' + entry['path'])
        archive, export = _ARCHIVE.search(record['provenance']), _EXPORT.search(record['provenance'])
        if (archive is None) == (export is None):
            raise ValueError('NATIVE_INPUT_FIXTURE_ORIGIN ' + entry['path'])
        (archives.add(archive.group(1)) if archive else exports.add(export.group(1)))
    if archives and not exports and len(archives) == 1:
        return 'archive', archives.pop()
    if exports and not archives:
        return 'export', sorted(exports)
    raise ValueError('NATIVE_INPUT_FIXTURE_ORIGIN_MIXED')


def derive_row(version, *, review=None, root=FIXTURES):
    review = load_review() if review is None else review
    # body_code_sha256 depends on the interpreter's bytecode: refuse rather than emit another runtime's digests.
    if sys.implementation.name + '-' + '.'.join(map(str, sys.version_info[:3])) != review['profile']['runtime']:
        raise ValueError('NATIVE_INPUT_RUNTIME_UNAVAILABLE')
    image = review['versions'][version]['image']
    spec = review['spec']
    kind, origin = _origin(version, spec, image, root)
    row = {'id': review['profile']['id'], 'runtime': review['profile']['runtime'], 'image': image}
    if kind == 'archive':
        row['archive_sha256'] = origin
    else:
        row['source_capture'] = {'schema': CAPTURE_SCHEMA, 'export_sha256': origin,
                                 'archive': None}
    row.update({'runtime_qualified': False, 'producer_registered': False,
                'sources': {name: source_pin(fixture_bytes(version, entry['path'], root=root), entry)
                            for name, entry in spec.items()},
                'validation_exception': deepcopy(review['profile']['validation_exception'])})
    return row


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
