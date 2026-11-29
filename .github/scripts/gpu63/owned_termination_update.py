"""Run the original paired CLI against only the newly bound owned side."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import zipfile

from guard.collectors.lifecycle import load_prepared
from guard.configuration import reviewed_check_settings
from guard.models import DataOrigin, Environment, canonical_json
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import validate_container_binding
from guard.store.bundle import export_bundle
from guard.store import Store
from guard.update_validation import _plain_path
from tools.mvp_a_input_preflight import _read
from tools.j02_run_config import dumps_toml
from tools.mvp_versions import versions
from stock_capture import CAP, MODEL, MODEL_INVENTORY, REVISION, save


NORMAL = frozenset({'OBS-02', 'PLT-02', 'PLT-06', 'OBS-04', 'REQ-20', 'REQ-09', 'REQ-10', 'REQ-07'})
ENTRYPOINT = 'from guard.cli import app; app()'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def ref(value):
    return {key: value[key] for key in ('kind', 'id', 'revision')} | {'sha256': value['content_sha256']}


def product_docs(root, report, store):
    evidence_path = root / 'evidence.zip'
    export_bundle(store.root, evidence_path, report_ref=report.ref())
    raw = evidence_path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files = json.loads(archive.read('manifest.json'))['files']
        if len(archive.namelist()) != len(files) + 1 or set(archive.namelist()) != {'manifest.json', *files}:
            raise ValueError('paired update ZIP inventory mismatch')
        bodies = {name: archive.read(name) for name in files}
        if any(sha(bodies[name]) != row['sha256'] or len(bodies[name]) != row['bytes'] for name, row in files.items()):
            raise ValueError('paired update ZIP member digest mismatch')
    with sqlite3.connect(':memory:') as conn:
        conn.deserialize(bodies['store.sqlite'])
        conn.execute('pragma query_only=on')
        if conn.execute('pragma quick_check').fetchall() != [('ok',)]:
            raise ValueError('paired update SQLite integrity check failed')
        docs = {}
        for kind, identity, revision, digest, body in conn.execute('select kind,id,revision,content_sha256,body from objects'):
            value = json.loads(body)
            if ref(value) != {'kind': kind, 'id': identity, 'revision': revision, 'sha256': digest} or digest != sha(
                    canonical_json({k: v for k, v in value.items() if k != 'content_sha256'})):
                raise ValueError('paired update document canonical digest mismatch')
            docs[identity, revision] = value
    return docs, bodies, {'zip_sha256': sha(raw), 'sqlite_sha256': sha(bodies['store.sqlite'])}


def resolve(documents, reference):
    value = documents[reference['id'], reference['revision']]
    if ref(value) != reference:
        raise ValueError('paired update evidence reference mismatch')
    return value


def run_termination_update(root, export, side, pack, env_path, target_path, prepared, result):
    return run_owned_update(root, export, side, pack, env_path, target_path, result,
                            check_id='LIF-10', prepared_path=prepared)


def _settings(check_id, root, prepared_path):
    if check_id in NORMAL and prepared_path is None:
        return reviewed_check_settings(check_id)
    if check_id == 'LIF-10' and prepared_path == root / 'assets/manifest.json':
        manifest = _plain_path(prepared_path)
        if manifest != _plain_path(root) / 'assets/manifest.json':
            raise ValueError('prepared manifest is outside the owned run')
        raw, _ = _read(manifest, max_bytes=CAP)
        load_prepared(manifest, expected_sha256=sha(raw))
        return {'prepared': str(manifest)}
    raise ValueError('unsupported owned check or prepared manifest')


def _input(path):
    raw, _ = _read(_plain_path(path), max_bytes=CAP)
    result = strict_json(raw, limit=CAP)
    if type(result) is not dict:
        raise ValueError('expected an owned input document')
    return result, sha(raw)


def _bound_target(target, env):
    mapping = target.get('model_mapping') or {}
    ref = env.ref().model_dump(mode='json')
    return (target.get('schema') == 'guard-kubernetes-request-binding-target/1' and target.get('environment_ref') == ref
            and target.get('observed_version') == env.engine.version and (target.get('engine') or {}).get('image_digest') == env.engine.image_digest
            and mapping.get('environment_ref') == ref and mapping.get('repository_id') == env.model.id
            and mapping.get('revision') == env.model.revision and mapping.get('inventory_sha256') == env.model.inventory_sha256)


def _verify_archived_startup(directory, env):
    target, target_digest = _input(directory / 'target.json')
    owner, _ = _input(directory / 'startup-owner.json')
    ref = env.ref().model_dump(mode='json')
    if (not _bound_target(target, env) or target.get('lab') is not False
            or target.get('synthetic') is True or owner.get('environment_ref') != ref or owner.get('version') != env.engine.version
            or owner.get('target_file_sha256') != target_digest or owner.get('same_owner_before_after') is not True
            or not re.fullmatch(r'[a-f0-9]{64}', owner.get('gpu_device_sha256') or '')):
        raise ValueError('declared comparison lacks a bound GPU startup observation')
    kube = target['kubernetes']
    for role, key in (('engine', 'owner_sha256'), ('probe', 'probe_owner_sha256')):
        pod = kube[role]
        validate_container_binding(pod)
        observed = {k: pod[k] for k in ('namespace_uid', 'pod_uid', 'container', 'container_id', 'node', 'restart_count', 'started_at')}
        observed.update(transport='kubernetes', image_reference=pod['image'], reported_image_id=pod['image_id'])
        if (pod['image'] != env.engine.image_digest or pod['container'] != role or pod['namespace'] != kube['run_id']
                or pod['restart_count'] != 0 or sha(canonical_json(observed)) != owner.get(key)):
            raise ValueError('declared comparison references different startup Pods')
    if (kube['engine']['namespace_uid'] != kube['probe']['namespace_uid']
            or kube['engine']['pod_uid'] == kube['probe']['pod_uid']):
        raise ValueError('declared comparison references different startup Pods')


def _environment(path, release, *, live=False):
    document, _ = _input(path)
    env = Environment.model_validate(document)
    if (not env.hash_ok() or env.engine.name != release['engine'] or env.engine.version != release['version']
            or env.engine.image_digest != release['image'] or env.data_origin == DataOrigin.EXAMPLE
            or (env.model.id, env.model.revision, env.model.inventory_sha256) != (MODEL, REVISION, MODEL_INVENTORY)
            or env.runtime.gpu_model not in ('L4', 'NVIDIA L4') or env.runtime.gpu_count != 1
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('environment does not match the selected pinned release, model and single L4')
    if not live and env.data_origin == DataOrigin.DECLARED:
        _verify_archived_startup(path.parent, env)
    return env


def run_owned_update(root, export, side, pack, env_path, target_path, result, *, check_id, prepared_path=None,
                     counterpart_environment=None):
    """Use the sealed opposite-side ENV specified by BYUL_GPU63_BASELINE_ENV or BYUL_GPU63_CANDIDATE_ENV."""
    from guard.models import Report

    options = _settings(check_id, root, prepared_path)
    releases = versions()
    if side not in releases:
        raise ValueError('unsupported owned side')
    other, = releases.keys() - {side}
    variable = f'BYUL_GPU63_{other.upper()}_ENV'
    counterpart_environment = counterpart_environment or os.environ.get(variable)
    if not counterpart_environment:
        result['native_cli_receipt'] = {'live_side': side, 'dispatch_started': False, 'report_emitted': False,
            'diagnostic': 'OWNED_COUNTERPART_ENVIRONMENT_UNAVAILABLE', 'required_environment_variable': variable}
        return None
    comparison_path = Path(counterpart_environment)
    try:
        comparison = _environment(comparison_path, releases[other])
    except (OSError, KeyError, TypeError, ValueError):
        result['native_cli_receipt'] = {'live_side': side, 'dispatch_started': False, 'report_emitted': False,
            'diagnostic': 'OWNED_COUNTERPART_ENVIRONMENT_UNVERIFIED', 'required_environment_variable': variable}
        return None
    live = _environment(env_path, releases[side], live=True)
    target, target_digest = _input(target_path)
    kube = target['kubernetes']
    if (not _bound_target(target, live) or live.engine.version != result['version']
            or kube['engine']['pod_uid'] != result['pod_uid'] or kube['probe']['pod_uid'] != result['probe_pod_uid']
            or kube['engine']['image'] != live.engine.image_digest or kube['engine']['image_id'] != result['image_id']):
        raise ValueError('live target, Pods and selected environment do not match')
    preserved = save(export, 'comparison-environment.json', comparison.model_dump(mode='json'))
    environments = {side: env_path, other: preserved}
    own = root / 'native-store'
    cli_output = root / 'guard-update'
    executor = pack.checks[check_id].executor
    config = {'adapter': {'name': 'vllm'}, 'update': {'mode': 'external', 'allowed_checks': [check_id]},
              'sides': {side: {'executors': {executor: 'kubernetes'},
                               executor: {'target': str(target_path), **options}},
                        other: {'executors': {}}}}
    config_path = export / 'native-update.toml'
    config_path.write_text(dumps_toml(config), encoding='utf-8')
    cli_args = ['update', '--pack', str(pack.path), '--baseline', str(environments['baseline']),
                '--candidate', str(environments['candidate']), '--policy', str(export / 'declared-policy.json'),
                '--config', str(config_path), '--store', str(own), '--output', str(cli_output)]
    main = subprocess.run([sys.executable, '-c', ENTRYPOINT, *cli_args], capture_output=True,
                          timeout=150, check=False, env={**os.environ, '_TYPER_STANDARD_TRACEBACK': '1', 'NO_COLOR': '1'})
    receipts = sorted(cli_output.glob('UPDATE-*/report.json'))
    product = {'actual_cli': 'guard update', 'exit_code': main.returncode,
               'live_side': side, 'preserved_counterpart_env': comparison.ref().model_dump(mode='json'),
               'counterpart_role': 'comparison_only', 'counterpart_data_origin': comparison.data_origin.value,
               'counterpart_startup_receipt_verified': comparison.data_origin == DataOrigin.DECLARED,
               'live_environment_data_origin': live.data_origin.value,
               'counterpart_executor_configured': False, 'config_sha256': sha(config_path.read_bytes())}
    result['native_cli_receipt'] = product
    if not receipts:
        errors = main.stderr.decode('utf-8', 'replace').splitlines()
        exceptions = [line for line in errors if re.fullmatch(r'(?:ValueError|FileNotFoundError|RuntimeError): [A-Z][A-Z_0-9 ]+', line)]
        product.update(report_emitted=False, stderr_sha256=sha(main.stderr), diagnostic=exceptions[-1] if exceptions else None)
        return None
    receipt, = receipts
    report_raw = receipt.read_bytes()
    report = Report.model_validate_json(report_raw)
    if not report.hash_ok() or report.mode.value != 'update' or report.official:
        raise ValueError('native update report has an unexpected identity or scope')
    docs, files, seals = product_docs(export, report, Store(own))
    live_report = resolve(docs, report.ref().model_dump(mode='json'))
    _, after_digest = _input(target_path)
    if after_digest != target_digest:
        raise ValueError('owned target changed during the product run')
    live_env = target['environment_ref']
    original_env = resolve(docs, live_env)
    if (target['kubernetes']['engine']['pod_uid'] != result['pod_uid'] or target['kubernetes']['probe']['pod_uid'] != result['probe_pod_uid']
            or target['kubernetes']['engine']['image_id'] != result['image_id'] or original_env['engine']['version'] != result['version']):
        raise ValueError('paired update current Pod identity mismatch')
    selected, = [x for x in live_report['by_check'] if x['check_id'] == check_id]
    active = selected.get(side) or {}
    inactive = selected.get(other) or {}
    if inactive.get('execution_status') not in (None, 'NOT_RUN', 'ABORTED'):
        raise ValueError('unexpected counterpart dispatch in the single GPU update')
    refs = {'RPT': ref(live_report), 'ENV': live_env}
    evidence = resolve(docs, active['evidence_ref']) if active.get('evidence_ref') else None
    if evidence is not None:
        refs['EVD'] = ref(evidence)
        refs['PLAN'] = evidence['plan']
        plan = resolve(docs, refs['PLAN'])
        if (evidence['environment'] != live_env or evidence['check_id'] != check_id
                or any(r not in evidence['refs'] for r in (live_env, refs['PLAN'])) or live_env not in plan['inputs']['environments']):
            raise ValueError('owned update EVD does not match this ENV and PLAN')
    if active.get('result'):
        resolution = resolve(docs, active['result'])
        refs['RES'] = ref(resolution)
        if resolution['check_id'] != check_id or not evidence or resolution['evidence'] != refs['EVD'] or refs['EVD'] not in resolution['refs']:
            raise ValueError('owned update RES does not match this EVD')
    if any(r not in live_report['refs'] for kind, r in refs.items() if kind != 'RPT'):
        raise ValueError('native update RPT is missing a selected reference')
    (export / 'report.json').write_bytes(report_raw)
    product.update(report_emitted=True, report_ref=refs['RPT'], counterpart_execution=inactive.get('execution_status'),
                   counterpart_evidence=inactive.get('evidence_ref'), report_scope='single-live-side-paired-comparison')
    result['product_verification'] = {**seals, 'report_file_sha256': sha(report_raw), 'refs': refs,
       'execution': active.get('execution_status'), 'abort_reason': (evidence or {}).get('execution', {}).get('abort_reason'),
       'security': active.get('security'), 'evidence_origin': (evidence or {}).get('data_origin'),
       'mode': report.mode.value, 'official': report.official}
    return files, evidence
