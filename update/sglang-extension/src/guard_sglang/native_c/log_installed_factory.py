"""File-pinned selection of the existing source-installed OBS-03 executor.

This factory consumes existing B stdout/envelope originals. It invokes no
source probe and does not require the caller to inject an in-memory capture.
"""
from copy import deepcopy
from pathlib import Path
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .log_installed_execution import installed_file_log_executor, recipe_files as parent_recipe
from .log_installation import SCHEMA, LIMIT
from .log_collection import prepare_log_outputs, publish_log_original

PROFILE = 'sglang-selected-installed-log-originals/1'
INPUT_SCHEMA = 'guard-sglang-selected-log-source-inputs/1'
IMPLEMENTATION = 'sglang-selected-installed-log-originals-v1'


def _read(reference):
    if (type(reference) is not dict or set(reference) != {'path', 'sha256'}
            or type(reference['path']) is not str or not 0 < len(reference['path']) <= 4096
            or type(reference['sha256']) is not str or re.fullmatch('[0-9a-f]{64}', reference['sha256']) is None):
        raise ValueError('C_LOG_SELECTED_ORIGINAL_REFERENCE_REQUIRED')
    path = Path(reference['path'])
    try:
        if (not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents))
                or not path.is_file() or not 0 < path.stat().st_size <= LIMIT):
            raise ValueError
        raw = dependency(str(path), reference['sha256'])
        if type(raw) is not bytes or not 0 < len(raw) <= LIMIT or sha256_hex(raw) != reference['sha256']:
            raise ValueError
        return raw
    except (OSError, ValueError, RuntimeError):
        raise ValueError('C_LOG_SELECTED_ORIGINAL_UNAVAILABLE_OR_CHANGED') from None


class SelectedInstalledLogExecutor:
    name = 'log_analysis'
    version = '0.1.0+sglang-selected-installed-log-originals'

    def __init__(self, config, *, runner=None):
        if (type(config) is not dict or set(config) != {'profile', 'log_collection', 'source_capture', 'source_stdout'}
                or config['profile'] != PROFILE or type(config['log_collection']) is not dict):
            raise ValueError('C_LOG_SELECTED_INSTALLATION_PROFILE_REQUIRED')
        self.config, self.runner = deepcopy(config), runner

    def _executor(self):
        # Re-read both selected originals for prepare() and again for run().
        # Missing/mutated files cannot silently reuse a cached earlier capture.
        raw = _read(self.config['source_capture'])
        stdout = _read(self.config['source_stdout'])
        document = strict_json(raw, limit=LIMIT)
        if (type(document) is not dict or set(document) != {'schema', 'capture', 'raw_stdout_sha256'}
                or document['schema'] != INPUT_SCHEMA or document['raw_stdout_sha256'] != sha256_hex(stdout)
                or type(document['capture']) is not dict or 'raw_stdout' in document['capture']
                or document['capture'].get('schema') != SCHEMA):
            raise ValueError('C_LOG_SELECTED_INSTALLATION_INPUT_CHANGED')
        return installed_file_log_executor(self.config['log_collection'],
            source_capture={**document['capture'], 'raw_stdout': stdout}, runner=self.runner)

    def prepare(self, check, env, values):
        return self._executor().prepare(check, env, values)

    def run(self, check, env, values, adapter, workdir):
        return self._executor().run(check, env, values, adapter, workdir)


def selected_installed_log_factory(config, *, runner=None):
    return SelectedInstalledLogExecutor(config, runner=runner)


def selected_log_analysis_factory(config):
    """Existing Guard root factory ABI; only this explicit SGLang section.

    The old direct factory and all source/hash/attempt checks stay unchanged.
    No collector/source/actor is activated by unrelated root configuration.
    """
    if (type(config) is not dict or type(config.get('log_analysis')) is not dict
            or config.get('lab_activation') or config.get('record_attestation')):
        raise ValueError('C_LOG_SELECTED_EXECUTOR_SECTION_REQUIRED')
    return selected_installed_log_factory(config['log_analysis'])


def prepare_selected_log_inputs(log_collection, *, source_capture, check, env, values, workdir, runner=None):
    """Retain existing source stdout and input refs; no probe or log read."""
    directory = Path(workdir)
    if not directory.is_absolute():
        raise ValueError('C_LOG_SELECTED_ABSOLUTE_INPUT_DIRECTORY_REQUIRED')
    # Existing constructors/preparation validate exact scope/source/catalog and
    # reader selection without invoking a Kubernetes API or local log read.
    parent = installed_file_log_executor(log_collection, source_capture=source_capture, runner=runner)
    _, _, prepared = parent.prepare(check, env, values)
    capture = deepcopy(source_capture); stdout = capture.pop('raw_stdout')
    metadata = canonical_json({'schema': INPUT_SCHEMA, 'capture': capture, 'raw_stdout_sha256': sha256_hex(stdout)})
    if len(metadata) > LIMIT:
        raise ValueError('C_LOG_SELECTED_INPUT_METADATA_LIMIT')
    reference = lambda name, raw: {'path': str(directory / name), 'sha256': sha256_hex(raw)}
    selection = {'profile': PROFILE, 'log_collection': deepcopy(log_collection),
        'source_capture': reference('selected-log-source-input.json', metadata),
        'source_stdout': reference('selected-log-source-stdout.json', stdout)}
    selected_raw = canonical_json(selection)
    if len(selected_raw) > LIMIT:
        raise ValueError('C_LOG_SELECTED_CONFIGURATION_LIMIT')
    # Validate the complete source/preparation and serialized input set before
    # creating the output directory. Rejected input is not a published trial.
    outputs = prepare_log_outputs(directory, ['selected-log-source-input.json',
        'selected-log-source-stdout.json', 'selected-log-executor.json'])
    for name, raw in [('selected-log-source-stdout.json', stdout),
            ('selected-log-source-input.json', metadata), ('selected-log-executor.json', selected_raw)]:
        publish_log_original(outputs[name], raw)
    return {'schema': 'guard-sglang-selected-log-input-preparation/1', 'selection': selection,
        'configuration_original': {**reference('selected-log-executor.json', selected_raw), 'bytes': len(selected_raw)},
        'preparation_sha256': sha256_hex(canonical_json(prepared)), 'probe_invoked': False,
        'log_source_read_invoked': False, 'producer_authenticated': False, 'whole_check_verified': False}


def recipe_files():
    return parent_recipe() | {Path(__file__)}
