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

_KEYS = {'profile', 'schema', 'engine', 'version', 'images', 'commit', 'rows', 'review', 'initialization_rows', 'profiler_rows', 'termination_rows', 'reviews', 'campaign'}
PROFILER_MODULES = {'vllm.profiler.wrapper', 'vllm.v1.worker.gpu_worker', 'vllm.entrypoints.serve.profile.api_router'}
TERMINATION_MODULES = {'vllm.v1.core.sched.scheduler', 'vllm.v1.request', 'vllm.v1.worker.gpu.model_runner', 'vllm.v1.worker.gpu.states',
                       'vllm.v1.worker.gpu.async_utils', 'vllm.entrypoints.openai.chat_completion.api_router',
                       'vllm.v1.worker.gpu.kv_connector', 'vllm.v1.worker.gpu.ec_connector', 'vllm.model_executor.models.qwen2',
                       'vllm.model_executor.offloader.base'}
MP = 'vllm.v1.executor.multiproc_executor'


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
                or any(row['rows'][name] == base.SOURCE_SHA[name] for name in row['rows'])
                or set(row['initialization_rows']) != {MP}
                or re.fullmatch(r'[0-9a-f]{64}', row['initialization_rows'][MP]) is None
                or set(row['profiler_rows']) != PROFILER_MODULES
                or any(re.fullmatch(r'[0-9a-f]{64}', sha) is None for sha in row['profiler_rows'].values())
                or set(row['termination_rows']) != TERMINATION_MODULES
                or any(re.fullmatch(r'[0-9a-f]{64}', sha) is None for sha in row['termination_rows'].values())
                or type(row['reviews']) is not dict or not set(row['reviews']) <= set(row['rows'])
                or any(type(points) is not dict or not points or any(type(text) is not str or not text for text in points.values())
                       for points in row['reviews'].values())
                or any(name in row['rows'] and row['rows'][name] != sha for name, sha in row['termination_rows'].items())
                or set(row['campaign']) != {'profile', 'schema'}
                or re.fullmatch(r'vllm-native-lifecycle-metadata/[0-9]+', row['campaign']['profile']) is None
                or row['campaign']['schema'] != row['campaign']['profile'].replace('vllm-native-lifecycle-metadata', 'guard-native-lifecycle-events')):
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


# --- Campaign composite variants (one engine boot per release, decision A) -------------
from . import vllm_campaign_release_rows_sensor as campaign_template  # noqa: E402
from . import vllm_campaign_lifecycle_sensor as campaign31  # noqa: E402

CAMPAIGNS = {row['campaign']['profile']: profile for profile, row in ROWS.items()}
if len(CAMPAIGNS) != len(ROWS) or set(CAMPAIGNS) & set(ROWS):
    raise ValueError('LIFECYCLE_RELEASE_CATALOG_INVALID')
CAMPAIGN_PROFILES = frozenset(CAMPAIGNS)


def is_campaign(profile):
    return type(profile) is str and profile in CAMPAIGNS


def campaign_release(profile):
    """The release-rows profile a campaign variant carries."""
    if not is_campaign(profile):
        raise ValueError('CAMPAIGN_LIFECYCLE_PROFILE_UNAVAILABLE')
    return CAMPAIGNS[profile]


def campaign_schema(profile):
    return row(campaign_release(profile))['campaign']['schema']


def campaign_for_version(version):
    """The campaign variant of an exact catalog release, or None."""
    found = [row['campaign']['profile'] for row in ROWS.values() if row['version'] == version]
    return found[0] if len(found) == 1 else None


def campaign_files(profile):
    """Installed member files of the variant: exact adapter bytes and the rendered release rows."""
    import hashlib
    return {'guard_lifecycle_base.py': BASE_SHA256,
            'guard_lifecycle_release.py': hashlib.sha256(render_source(campaign_release(profile))).hexdigest(),
            'guard_lifecycle_initialization.py': campaign31.INITIALIZATION14_SHA256,
            'guard_lifecycle_profiler.py': campaign31.PROFILER15_SHA256,
            'guard_lifecycle_termination.py': campaign31.TERMINATION23_SHA256}


def campaign_spec(profile):
    release = row(campaign_release(profile))
    return {'profile': profile, 'schema': release['campaign']['schema'], 'commit': release['commit'],
            'files': dict(sorted(campaign_files(profile).items())),
            'initialization_rows': dict(release['initialization_rows']),
            'profiler_rows': dict(sorted(release['profiler_rows'].items())),
            'termination_rows': dict(sorted(release['termination_rows'].items()))}


def render_campaign(profile):
    data = json.loads(json.dumps(campaign_spec(profile), sort_keys=True))
    return Path(campaign_template.__file__).read_bytes() + (
        '\nSPEC = ' + repr(data) + "\nif __name__ == '__main__':\n    main()\n").encode()


def campaign_source_rows(profile, base_sources):
    """Module pins of the variant: /8 with the release rows, plus the release initialization, profiler and termination rows (configure order)."""
    release = row(campaign_release(profile))
    return {**source_rows(release['profile'], base_sources), **release['initialization_rows'], **release['profiler_rows'],
            **release['termination_rows']}
