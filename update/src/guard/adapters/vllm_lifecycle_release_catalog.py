"""Catalog of /8 base release-row profiles (vLLM releases after 0.31.0), data only.

Each catalog row is one exact engine release: profile/schema id, images, source
commit and the exact installed bytes (sha256) of the /8 modules whose wrapped
functions are code-equal to the /8 pins (docs/dev-1/vllm-032-033-pin-compare.md).
The engine-side asset is the release-rows template with the row appended as SPEC.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

from . import vllm_lifecycle_release_rows_sensor as template
from . import vllm_lifecycle_release_sensor as release25
from . import vllm_lifecycle_sensor as base

_KEYS = {'profile', 'schema', 'engine', 'version', 'images', 'commit', 'rows', 'review'}


def _catalog():
    data = json.loads((Path(__file__).with_name('assets') / 'vllm_lifecycle_release_rows.json').read_bytes())
    if data.get('schema') != 'guard-lifecycle-release-rows/1':
        raise ValueError('LIFECYCLE_RELEASE_CATALOG_INVALID')
    rows = {}
    for row in data['profiles']:
        number = re.fullmatch(r'vllm-native-lifecycle-metadata/([0-9]+)', row.get('profile', ''))
        if (set(row) != _KEYS or number is None or row['profile'] in rows
                or row['schema'] != 'guard-native-lifecycle-events/' + number.group(1)
                or row['engine'] != 'vllm' or re.fullmatch(r'[0-9a-f]{40}', row['commit']) is None
                or not row['images'] or not row['rows'] or set(row['rows']) - set(base.SOURCE_SHA)
                or any(re.fullmatch(r'[0-9a-f]{64}', sha) is None for sha in row['rows'].values())
                or any(row['rows'][name] == base.SOURCE_SHA[name] for name in row['rows'])):
            raise ValueError('LIFECYCLE_RELEASE_CATALOG_INVALID')
        rows[row['profile']] = row
    return rows


ROWS = _catalog()
PROFILES = frozenset(ROWS)
BASE_SHA256 = release25.BASE_SHA256


def contains(profile):
    return type(profile) is str and profile in ROWS


def row(profile):
    if not contains(profile):
        raise ValueError('LIFECYCLE_PROFILE_UNAVAILABLE')
    return ROWS[profile]


def commit(profile):
    return row(profile)['commit']


def schema(profile):
    return row(profile)['schema']


def source_rows(profile, base_sources):
    """The /8 table with this release's rows; other modules keep their previous pin."""
    rows = row(profile)['rows']
    if set(rows) - set(base_sources):
        raise ValueError('LIFECYCLE_RELEASE_ROWS_UNAVAILABLE')
    return {**base_sources, **rows}


def spec(profile):
    selected = row(profile)
    return {'profile': selected['profile'], 'schema': selected['schema'], 'commit': selected['commit'],
            'rows': dict(sorted(selected['rows'].items())), 'base_sha256': BASE_SHA256}


def render_source(profile):
    # Canonical ordering keeps a row byte-identical when other catalog rows are added.
    data = json.loads(json.dumps(spec(profile), sort_keys=True))
    return Path(template.__file__).read_bytes() + (
        '\nSPEC = ' + repr(data) + "\nif __name__ == '__main__':\n    main()\n").encode()


def matches(profile, engine, version, image):
    selected = row(profile)
    return engine == selected['engine'] and version == selected['version'] and image in selected['images']
