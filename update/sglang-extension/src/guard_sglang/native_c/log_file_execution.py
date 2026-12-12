"""Explicit SGLang selection of retained-copy plus current Pod log collection.

Only pre-existing approved trial inputs are consumed. Neither preparation nor
execution sends a trial request, starts a producer or manufactures a dump.
"""
from copy import deepcopy
from pathlib import Path
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import Plan, Policy, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .log_collection import prepare_log_collection
from .log_file_reader import ExistingLogFileReader, collect_existing_file_log_originals
from .log_kubernetes_reader import KubernetesLogSourceReader

PROFILE = 'sglang-existing-file-and-kubernetes-log-collection/1'
KUBERNETES_ONLY_PROFILE = 'sglang-installed-kubernetes-log-collection/1'


class ExistingFileLogExecutor:
    name = 'log_analysis'
    version = '0.1.0+sglang-existing-log-files'

    def __init__(self, config, *, runner=None):
        self.config = deepcopy(config)
        self.runner = runner

    def prepare(self, check, env, values):
        config = self.config
        keys = {'profile', 'attempt_id'} | {k + suffix for k in ('policy', 'plan', 'target', 'inputs') for suffix in ('', '_sha256')}
        if (check.id != 'OBS-03' or check.executor != self.name or type(config) is not dict or set(config) != keys
                or config.get('profile') not in (PROFILE,KUBERNETES_ONLY_PROFILE)
                or any(type(config[k]) is not str or not config[k] for k in keys)
                or any(re.fullmatch('[0-9a-f]{64}', config[k + '_sha256']) is None for k in ('policy', 'plan', 'target', 'inputs'))):
            raise ValueError('C_LOG_FILE_EXECUTOR_SELECTION_REQUIRED')
        docs = {k: strict_json(dependency(config[k], config[k + '_sha256']), limit=1024 * 1024)
            for k in ('policy', 'plan', 'target', 'inputs')}
        policy = Policy.model_validate(docs['policy'])
        plan = Plan.model_validate(docs['plan'])
        inputs = docs['inputs']
        if (type(inputs) is not dict or set(inputs) != {'schema', 'sources', 'trial', 'originals'}
                or inputs.get('schema') != 'guard-sglang-existing-log-file-inputs/1'
                or policy.values.get('OBS-03') != values):
            raise ValueError('C_LOG_FILE_EXECUTOR_INPUTS_REQUIRED')
        args = dict(check=check, env=env, policy=policy, plan=plan, attempt_id=config['attempt_id'],
            sources=inputs['sources'], trial=inputs['trial'], target=docs['target'])
        prepared = prepare_log_collection(**args)
        sources = inputs['sources']; originals = inputs['originals']
        copies = [s for s in sources if s['kind'] == 'container_file' and s['role'] == 'copy']
        engines = [s for s in sources if s['kind'] == 'kubernetes_pod_logs' and s['role'] == 'engine']
        only_engine=config['profile']==KUBERNETES_ONLY_PROFILE
        if (len(engines) != 1 or (bool(copies) if only_engine else not copies)
                or len(copies) + len(engines) != len(sources)
                or type(originals) is not list or len(originals) != len(copies)
                or any(type(o) is not dict or type(o.get('source_id')) is not str for o in originals)
                or {o['source_id'] for o in originals} != {s['id'] for s in copies}):
            raise ValueError('C_LOG_FILE_EXECUTOR_EXACT_EXISTING_READERS_REQUIRED')
        for source in copies:
            original = next(o for o in originals if o['source_id'] == source['id'])
            ExistingLogFileReader(env, docs['target'], prepared, source, original)
        # Constructor checks existing source pin, selected target and ENV; no
        # Pod API/log call and no retained-copy read occurs in prepare(). The
        # runner is intentionally absent here: the source gate rejects an
        # injected transport outside the selected run boundary. run() creates
        # the reader again with the approved runner.
        KubernetesLogSourceReader(env, docs['target'], prepared, engines[0])
        return args, deepcopy(originals), prepared

    def run(self, check, env, values, adapter, workdir):
        args, originals, _ = self.prepare(check, env, values)
        if self.config['profile']==KUBERNETES_ONLY_PROFILE:
            from .log_kubernetes_reader import collect_kubernetes_log_originals
            return collect_kubernetes_log_originals(**args,workdir=workdir,runner=self.runner)
        return collect_existing_file_log_originals(**args, originals=originals,
            workdir=workdir, runner=self.runner)


def existing_file_log_executor(config, *, runner=None):
    return ExistingFileLogExecutor(config, runner=runner)


def recipe_files():
    from .log_file_reader import recipe_files as parent
    from guard.adapters import vllm_file_read_sensor
    return parent() | {Path(__file__), Path(vllm_file_read_sensor.__file__)}
