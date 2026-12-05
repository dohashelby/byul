"""판본별 정확 bytes 행. 태그 소스 후보는 이미지 검토·생산자 등록이 아니다."""
import json
from pathlib import Path

_ASSETS = Path(__file__).with_name('assets')
ROWS = json.loads((_ASSETS / 'vllm_observer_pin_rows.json').read_bytes())['modules']
# 다른 판본 이미지의 정확 bytes 행(판본 → 모듈 → 행). 행의 points는 이전 고정값 판본과 code 객체가
# 같다고 함수 단위로 확인한 대상만 담는다. 관측기가 감싸는 대상이 모두 points에 있을 때만 그 판본의
# SHA를 더한다(바뀐 대상이 하나라도 있으면 그 모듈은 그 판본에서 감싸지 않고 공백으로 남는다).
RELEASE_ROWS = json.loads((_ASSETS / 'vllm_observer_release_rows.json').read_bytes())['releases']
SOURCE_BYTES = {row['sha256']: row['size'] for row in ROWS.values()}
SOURCE_BYTES.update({row['sha256']: row['size'] for release in RELEASE_ROWS.values()
                     for row in release['modules'].values()})
# The 0.7.0 V1 image's Python files match clean tag 5204ff5c. These are
# separate exact rows for the two reviewed cache/slot points, not a release
# wildcard and not producer/GPU registration.
BASELINE_ROWS = {
    'vllm.v1.core.kv_cache_manager': {
        'sha256': '39f087609c2049d6383d45ae098d5b5a54749d32f14ab6d4cf779d3f54390355',
        'size': 22785,
    },
    'vllm.v1.worker.gpu_input_batch': {
        'sha256': '89770d22d9398a061d96e4aa547a8afbacaf0eeff589e1dcf3df45503a4ab40c',
        'size': 18246,
    },
}


def _target_points(value):
    """관측기 대상 표 값의 qualname 집합. ('C.m', 'f') 또는 {'C': ('m',)}. 형식이 다르면 None."""
    if type(value) is tuple and all(type(point) is str for point in value):
        return set(value)
    if type(value) is dict and all(type(owner) is str and type(methods) is tuple
                                   and all(type(method) is str for method in methods)
                                   for owner, methods in value.items()):
        return {f'{owner}.{method}' for owner, methods in value.items() for method in methods}
    return None


def release_pins(name, points):
    """대상 함수가 모두 함수 단위로 같다고 확인된 판본 행의 SHA들(판본 순서)."""
    if not points:
        return ()
    return tuple(release['modules'][name]['sha256'] for _, release in sorted(RELEASE_ROWS.items())
                 if name in release['modules'] and points <= set(release['modules'][name]['points']))


def candidate_sources(previous, modules):
    """선택한 관측 대상에만 정확 후보 SHA 행을 더한다.

    modules가 모듈 → 대상 함수 표이면 다른 판본 행도 대상 함수가 모두 같을 때 더한다.
    모듈 이름만 주면 대상 함수를 알 수 없으므로 다른 판본 행은 더하지 않는다."""
    result = dict(previous)
    for name in modules:
        if name not in result:
            continue
        pins = result[name] if type(result[name]) is tuple else (result[name],)
        added = (ROWS[name]['sha256'],) if name in ROWS else ()
        if type(modules) is dict:
            added += release_pins(name, _target_points(modules[name]))
        result[name] = tuple(dict.fromkeys((*pins, *added)))
    return result


def baseline_sources(previous, modules):
    """Add only the exact 0.7.0 V1 file rows selected by this observer."""
    result = dict(previous)
    for name in modules:
        if name not in BASELINE_ROWS or name not in result:
            continue
        pins = result[name] if type(result[name]) is tuple else (result[name],)
        result[name] = tuple(dict.fromkeys((*pins, BASELINE_ROWS[name]['sha256'])))
    return result


def layout(observer, module):
    row = ROWS.get(module)
    if row and getattr(observer, '_source_pins', {}).get(module) == row['sha256']:
        return row.get('layout', {})
    return {}
