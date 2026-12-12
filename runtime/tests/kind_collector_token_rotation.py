#!/usr/bin/env python3
"""Isolated Linux kind proof for collector projected-token rotation; no token output."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


IMAGE = 'python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016'
NAMESPACE = 'byul-token-test'
DEPLOYMENT = 'byul-collector-token-rotator'
DIRECTORY = '/etc/byul/collector-credentials'


def command(parts, *, data=None, timeout=120, env=None):
    result = subprocess.run(parts, input=data, capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError(f'command failed: {parts[0]} {parts[1]} code={result.returncode}')
    return result.stdout


def jwt_expiry(token):
    part = token.split('.')[1]
    payload = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    return int(payload['exp'])


def credential(docker, node):
    raw = command([docker, 'exec', node, 'cat', DIRECTORY + '/collector.kubeconfig'])
    doc = json.loads(raw)
    return doc, doc['users'][0]['user']['token']


def check_scoped(kubectl, base, doc, work, *, expected):
    path = work / 'scoped-check.kubeconfig'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(doc, stream)
        result = subprocess.run([kubectl, '--kubeconfig', str(path), '-n', NAMESPACE,
                                 'get', 'pods', '-o', 'name'], capture_output=True, timeout=20)
        if (result.returncode == 0) != expected:
            raise RuntimeError('scoped Kubernetes authentication outcome mismatched expectation')
    finally:
        path.unlink(missing_ok=True)


def log(label, **fields):
    print(json.dumps({'event': label, 'utc': datetime.now(timezone.utc).isoformat(), **fields}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--kind', required=True)
    parser.add_argument('--kubectl', required=True)
    parser.add_argument('--docker', default='docker')
    parser.add_argument('--cluster', default='byul-token-rotation-1213')
    parser.add_argument('--reuse-cluster', action='store_true',
                        help='use an existing kind cluster with an isolated namespace; never delete it')
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(work, 0o700)
    kubeconfig = work / 'kind.kubeconfig'
    env = {**os.environ, 'KUBECONFIG': str(kubeconfig)}
    kind_config = work / 'kind-config.yaml'
    kind_config.write_text('kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n'
                           '- role: control-plane\n  image: kindest/node:v1.37.0\n'
                           '  kubeadmConfigPatches:\n  - |\n    kind: ClusterConfiguration\n'
                           '    apiServer:\n      extraArgs:\n        service-account-extend-token-expiration: "false"\n')
    root = Path(__file__).resolve().parents[1] / 'deploy/gateway/customer'
    created = False
    namespace_created = False
    host_directory_created = False
    result = {'cluster': args.cluster, 'projected_expiration_requested_s': 600}
    try:
        if args.reuse_cluster:
            command([args.kind, 'export', 'kubeconfig', '--name', args.cluster,
                     '--kubeconfig', str(kubeconfig)], env=env)
            log('existing_cluster_isolated_namespace')
        else:
            log('cluster_create_start')
            command([args.kind, 'create', 'cluster', '--name', args.cluster,
                     '--config', str(kind_config), '--wait', '180s'], timeout=300, env=env)
            created = True
        node = command([args.kubectl, 'get', 'nodes', '-o', 'jsonpath={.items[0].metadata.name}'], env=env).decode()
        command([args.docker, 'pull', IMAGE], timeout=300)
        command([args.kind, 'load', 'docker-image', IMAGE, '--name', args.cluster], timeout=300, env=env)
        rbac = {'apiVersion': 'v1', 'kind': 'List', 'items': [
            {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': NAMESPACE}},
            {'apiVersion': 'v1', 'kind': 'ServiceAccount', 'metadata': {'name': 'byul-collector', 'namespace': NAMESPACE},
             'automountServiceAccountToken': False},
            {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'Role',
             'metadata': {'name': 'byul-collector', 'namespace': NAMESPACE},
             'rules': [{'apiGroups': [''], 'resources': ['pods'], 'verbs': ['get', 'list']}]},
            {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'RoleBinding',
             'metadata': {'name': 'byul-collector', 'namespace': NAMESPACE},
             'subjects': [{'kind': 'ServiceAccount', 'name': 'byul-collector', 'namespace': NAMESPACE}],
             'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': 'byul-collector'}}]}
        if command([args.kubectl, 'get', 'namespace', NAMESPACE, '--ignore-not-found', '-o', 'name'], env=env):
            raise RuntimeError('isolated test namespace already exists')
        command([args.kubectl, 'apply', '-f', '-'], data=json.dumps(rbac).encode(), env=env)
        namespace_created = True
        if subprocess.run([args.docker, 'exec', node, 'test', '-e', DIRECTORY], capture_output=True).returncode == 0:
            raise RuntimeError('isolated host credential directory already exists')
        command([args.docker, 'exec', node, 'install', '-d', '-o', '10011', '-g', '10010', '-m', '0700', DIRECTORY])
        host_directory_created = True
        view = json.loads(command([args.kubectl, 'config', 'view', '--raw', '--flatten', '--minify', '-o', 'json'], env=env))
        bootstrap = command([args.kubectl, '-n', NAMESPACE, 'create', 'token', 'byul-collector', '--duration=600s'], env=env).decode().strip()
        cluster = view['clusters'][0]['cluster']
        doc = {'apiVersion': 'v1', 'kind': 'Config', 'preferences': {},
               'clusters': [{'name': 'kind', 'cluster': cluster}],
               'users': [{'name': 'collector', 'user': {'token': bootstrap}}],
               'contexts': [{'name': 'kind', 'context': {'cluster': 'kind', 'user': 'collector',
                                                      'namespace': NAMESPACE}}],
               'current-context': 'kind'}
        command([args.docker, 'exec', '-i', node, 'sh', '-c',
                 'umask 077; cat > ' + DIRECTORY + '/collector.kubeconfig; '
                 'chown 10011:10010 ' + DIRECTORY + '/collector.kubeconfig; '
                 'chmod 0600 ' + DIRECTORY + '/collector.kubeconfig'], data=json.dumps(doc).encode())
        manifest = command([sys.executable, str(root / 'collector_rbac.py'), 'render-rotator',
                            '--namespace', NAMESPACE, '--node', node, '--image', IMAGE,
                            '--uid', '10011', '--gid', '10010', '--host-directory', DIRECTORY,
                            '--expiration-seconds', '600'])
        command([args.kubectl, 'apply', '-f', '-'], data=manifest, env=env)
        command([args.kubectl, '-n', NAMESPACE, 'rollout', 'status', 'deployment/' + DEPLOYMENT,
                 '--timeout=180s'], timeout=200, env=env)
        current_doc, initial = credential(args.docker, node)
        check_scoped(args.kubectl, env, current_doc, work, expected=True)
        lifetime = jwt_expiry(initial) - time.time()
        result['actual_initial_lifetime_s'] = round(lifetime)
        log('initial_ready', lifetime_s=round(lifetime))
        started = time.monotonic()
        while time.time() <= jwt_expiry(bootstrap) + 2:
            time.sleep(20)
            current_doc, token = credential(args.docker, node)
            if token != initial and 'rotated_after_s' not in result:
                result['rotated_after_s'] = round(time.monotonic() - started)
                log('projected_rotated', seconds=result['rotated_after_s'])
        result['kubelet_rotation_observed'] = 'rotated_after_s' in result
        if not result['kubelet_rotation_observed']:
            log('projected_rotation_not_observed', projected_lifetime_s=round(lifetime))
        check_scoped(args.kubectl, env, doc, work, expected=False)
        check_scoped(args.kubectl, env, current_doc, work, expected=True)
        result['expired_old_rejected'] = True
        log('expired_bootstrap_rejected_current_accepted')
        command([args.docker, 'exec', node, 'chmod', '0500', DIRECTORY])
        try:
            command([args.kubectl, '-n', NAMESPACE, 'rollout', 'restart', 'deployment/' + DEPLOYMENT], env=env)
            time.sleep(35)
            logs = command([args.kubectl, '-n', NAMESPACE, 'logs', 'deployment/' + DEPLOYMENT,
                            '--tail=40'], env=env).decode()
            if 'TOKEN_REFRESH_ERROR' not in logs:
                raise RuntimeError('refresh failure warning not observed')
            result['failure_warning_observed'] = True
            log('refresh_failure_warned')
        finally:
            command([args.docker, 'exec', node, 'chmod', '0700', DIRECTORY])
        command([args.kubectl, '-n', NAMESPACE, 'rollout', 'status', 'deployment/' + DEPLOYMENT,
                 '--timeout=180s'], timeout=200, env=env)
        recovered, _ = credential(args.docker, node)
        check_scoped(args.kubectl, env, recovered, work, expected=True)
        result['recovered'] = True
        log('recovered_and_authenticated')
        (work / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    finally:
        if namespace_created:
            subprocess.run([args.kubectl, 'delete', 'namespace', NAMESPACE, '--wait=true', '--timeout=180s'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=200, env=env)
        if host_directory_created:
            subprocess.run([args.docker, 'exec', node, 'rm', '-rf', DIRECTORY],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if created:
            subprocess.run([args.kind, 'delete', 'cluster', '--name', args.cluster],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180, env=env)
            log('cluster_deleted')
        kubeconfig.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
