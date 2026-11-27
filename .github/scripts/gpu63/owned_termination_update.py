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

from guard.models import Environment, canonical_json
from guard.store.bundle import export_bundle
from guard.store import Store
from tools.j02_run_config import dumps_toml


RELEASES = {
    'baseline': ('0.30.0', 'lif10-live-ef12d126e839'),
    'candidate': ('0.31.0', 'lif10-live-e5351ac65ae9'),
}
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
                            check_id='LIF-10', options={'prepared': str(prepared)})


def run_owned_update(root, export, side, pack, env_path, target_path, result, *, check_id, options, counterpart_root=None):
    from guard.models import Report

    other, = RELEASES.keys() - {side}
    version, archived_run = RELEASES[other]
    comparison_path = (counterpart_root or root.parent) / archived_run / 'export/environment.json'
    comparison = Environment.model_validate_json(comparison_path.read_bytes())
    if not comparison.hash_ok() or comparison.engine.version != version:
        raise ValueError('preserved comparison environment is unverified')
    environments = {side: env_path, other: comparison_path}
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
    target = json.loads(target_path.read_bytes())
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
