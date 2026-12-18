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

_KEYS = {'profile', 'schema', 'engine', 'version', 'images', 'commit', 'rows', 'review', 'initialization_rows', 'profiler_rows', 'termination_rows', 'reviews', 'campaign', 'stream_rows', 'stream'}
PROFILER_MODULES = {'vllm.profiler.wrapper', 'vllm.v1.worker.gpu_worker', 'vllm.entrypoints.serve.profile.api_router'}
TERMINATION_MODULES = {'vllm.v1.core.sched.scheduler', 'vllm.v1.request', 'vllm.v1.worker.gpu.model_runner', 'vllm.v1.worker.gpu.states',
                       'vllm.v1.worker.gpu.async_utils', 'vllm.entrypoints.openai.chat_completion.api_router',
                       'vllm.v1.worker.gpu.kv_connector', 'vllm.v1.worker.gpu.ec_connector', 'vllm.model_executor.models.qwen2',
                       'vllm.model_executor.offloader.base'}
MP = 'vllm.v1.executor.multiproc_executor'
STREAM_MODULES = {'uvicorn.protocols.http.h11_impl', 'uvicorn.protocols.http.httptools_impl', 'uvicorn.protocols.http.flow_control'}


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
                or row['campaign']['schema'] != row['campaign']['profile'].replace('vllm-native-lifecycle-metadata', 'guard-native-lifecycle-events')
                or set(row['stream_rows']) != STREAM_MODULES
                or any(re.fullmatch(r'[0-9a-f]{64}', sha) is None for sha in row['stream_rows'].values())
                or set(row['stream']) != {'profile', 'schema'}
                or re.fullmatch(r'vllm-native-lifecycle-metadata/[0-9]+', row['stream']['profile']) is None
                or row['stream']['schema'] != row['stream']['profile'].replace('vllm-native-lifecycle-metadata', 'guard-native-lifecycle-events')):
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
from . import vllm_release_observation_sensor as release_observation  # noqa: E402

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


# --- Stream variants (/12 over the release rows; 0.30.0 /29, 0.31.0 /12) ----------------
STREAMS = {row['stream']['profile']: profile for profile, row in ROWS.items()}
if len(STREAMS) != len(ROWS) or set(STREAMS) & (set(ROWS) | set(CAMPAIGNS)):
    raise ValueError('LIFECYCLE_RELEASE_CATALOG_INVALID')
STREAM_PROFILES = frozenset(STREAMS)
COMPOSITE_PROFILES = CAMPAIGN_PROFILES | STREAM_PROFILES
# Campaign members in the /38 configure order; the REQ-12 output delivery member (2026-12-07) is last,
# as in /37·/38. Its wrapped output_processor functions were reviewed on each release's installed bytes
# (assets/vllm_output_delivery_review.json versions.<version>).
_MEMBERS = {'campaign': ('initialization', 'profiler', 'termination', 'output'), 'stream': ('stream',)}
# Members whose adapter adds no source pin (SOURCE_ADDITIONS == {}): no catalog rows. The output member
# wraps vllm.v1.engine.output_processor, which the release row itself pins.
_ROWLESS_MEMBERS = frozenset({'output'})


def is_stream(profile):
    return type(profile) is str and profile in STREAMS


def is_composite(profile):
    return is_campaign(profile) or is_stream(profile)


def stream_release(profile):
    """The release-rows profile a stream variant carries."""
    if not is_stream(profile):
        raise ValueError('STREAM_LIFECYCLE_PROFILE_UNAVAILABLE')
    return STREAMS[profile]


def stream_schema(profile):
    return row(stream_release(profile))['stream']['schema']


def stream_for_version(version):
    """The stream variant of an exact catalog release, or None."""
    found = [row['stream']['profile'] for row in ROWS.values() if row['version'] == version]
    return found[0] if len(found) == 1 else None


def composite_release(profile):
    return campaign_release(profile) if is_campaign(profile) else stream_release(profile)


def composite_schema(profile):
    return campaign_schema(profile) if is_campaign(profile) else stream_schema(profile)


def composite_members(profile):
    return _MEMBERS['campaign' if is_campaign(profile) else 'stream'] if is_composite(profile) else ()


def member_rows(profile, member):
    if member in _ROWLESS_MEMBERS:
        composite_release(profile)  # The profile must still be a catalog composite.
        return {}
    return dict(sorted(row(composite_release(profile))[member + '_rows'].items()))


def member_modules():
    """Adapter module installed for each composite member file (bytes unchanged)."""
    from . import vllm_initialization_sensor, vllm_profiler_sensor, vllm_stream_buffer_sensor, vllm_termination_sensor
    from . import vllm_output_delivery_sensor
    return {'initialization': vllm_initialization_sensor, 'profiler': vllm_profiler_sensor,
            'termination': vllm_termination_sensor, 'stream': vllm_stream_buffer_sensor,
            'output': vllm_output_delivery_sensor}


# The output member is the exact /37·/38 file (OUTPUT_DELIVERY_SHA256), installed unchanged.
_MEMBER_SHA256 = {'initialization': campaign31.INITIALIZATION14_SHA256, 'profiler': campaign31.PROFILER15_SHA256,
                  'termination': campaign31.TERMINATION23_SHA256, 'stream': release_observation.STREAM_SHA256,
                  'output': campaign31.OUTPUT_DELIVERY_SHA256}


def campaign_files(profile):
    """Installed member files of a composite variant: exact adapter bytes and the rendered release rows."""
    import hashlib
    files = {'guard_lifecycle_base.py': BASE_SHA256,
             'guard_lifecycle_release.py': hashlib.sha256(render_source(composite_release(profile))).hexdigest()}
    for member in composite_members(profile):
        files[campaign_template.MEMBER_FILES[member]] = _MEMBER_SHA256[member]
    return files


def campaign_spec(profile):
    release = row(composite_release(profile))
    members = composite_members(profile)
    return {'profile': profile, 'schema': composite_schema(profile), 'commit': release['commit'],
            'files': dict(sorted(campaign_files(profile).items())), 'members': list(members),
            'rows': {member: member_rows(profile, member) for member in members},
            'open_sink': is_campaign(profile)}


def render_campaign(profile):
    data = json.loads(json.dumps(campaign_spec(profile), sort_keys=True))
    return Path(campaign_template.__file__).read_bytes() + (
        '\nSPEC = ' + repr(data) + "\nif __name__ == '__main__':\n    main()\n").encode()


def campaign_source_rows(profile, base_sources):
    """Module pins of a composite variant: /8 with the release rows, then each member's rows (configure order)."""
    result = source_rows(composite_release(profile), base_sources)
    for member in composite_members(profile):
        result.update(member_rows(profile, member))
    return result
