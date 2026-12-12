"""Private exact model-source data and revision validator reused by A consumers."""
from pathlib import Path
import re
from guard.models import sha256_hex
from guard.adapters.vllm_file_read_sensor import dependency
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_recording_context import _integer

AUTH = 'sglang.srt.utils.auth'
SELECTOR = 'sglang.srt.entrypoints.openai.serving_base'
TOKENIZER = 'sglang.srt.managers.tokenizer_manager'
RUNNER = 'sglang.srt.model_executor.model_runner'
WORKER = 'sglang.srt.managers.tp_worker'

def _hash(v):
    return type(v) is str and re.fullmatch('[0-9a-f]{64}', v) is not None

def _configuration_revision(value):
    if value is None:
        return True
    if (type(value) is not dict or set(value) != {'schema','observed_ns','model_config_revision',
            'hf_config_commit','hf_config_reference','approved_revision_binding_verified',
            'actual_weight_revision_verified','device_execution_verified'}
            or value['schema'] != 'guard-sglang-request-configuration-revision-candidate/1'
            or not _integer(value['observed_ns'])
            or value['hf_config_reference'] is not None and not _hash(value['hf_config_reference'])
            or any(value[k] is not False for k in ('approved_revision_binding_verified',
                'actual_weight_revision_verified','device_execution_verified'))):
        return False
    for name in ('model_config_revision','hf_config_commit'):
        item = value[name]
        if type(item) is not dict or set(item) != {'kind','hmac_sha256','git_commit'}:
            return False
        if type(item['kind']) is not str or item['kind'] not in {'absent','none','empty','unknown','opaque','git_commit'}:
            return False
        if item['kind'] in {'opaque','git_commit'}:
            if not _hash(item['hmac_sha256']):
                return False
        elif item['hmac_sha256'] is not None:
            return False
        if item['kind'] == 'git_commit':
            if type(item['git_commit']) is not str or re.fullmatch('[0-9a-f]{40}',item['git_commit']) is None:
                return False
        elif item['git_commit'] is not None:
            return False
    return True

def release(version):
    if type(version) is not str or version not in {'0.5.22','0.5.23'}:
        raise ValueError('SGLANG_MODEL_SOURCE_VERSION_UNSUPPORTED')
    raw=dependency(Path(__file__).parent/'assets'/'sglang_reuse_a_model_selection_sources.json',
        '89a8d22810d09476be22e4443714eedf89c14ee2ccc3ae7317dc561e74cc3e01')
    data=strict_json(raw,limit=2*1024**2)
    if data['schema']!='guard-sglang-model-selection-source-candidates/1':
        raise ValueError('SGLANG_MODEL_CATALOG_INVALID')
    row,=[r for r in data['releases'] if r['version']==version]
    return row
