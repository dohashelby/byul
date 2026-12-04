"""Offline environment-S PLT-09 lab preparation; no cluster calls or deployment.

Reused selectively from 478672ea46ca9cbdeba24a334cad2528a956e07a,
.github/scripts/gpu63/campaign_update.py. Receivers acknowledge synthetic records;
these assets do not represent the Runtime SDK or the production recording path.
"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import os
import subprocess
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_binding import verify_owned_pod
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from tools.gpu_a_run_inputs import _binding
from tools.sglang_env_s_workloads import ENGINE_UID

def _owned_directory(path, mode, *, engine=False):
    path.mkdir(mode=mode)
    path.chmod(mode)
    if engine:
        os.chown(path, ENGINE_UID, 0)
    return path


RECORD_DIR = "/guard-record-transport"


RECORD_NAMES = {"collector": "collector.guard-lab", "sink": "sink.guard-lab", "engine": "engine.guard-lab"}


RECORD_WRONG_NAME = "wrong.guard-lab"


RECORD_PORTS = {"collector": 8443, "sink": 8444}


RECORD_ROLES = {"collector": "record-collector", "sink": "record-sink"}


RECORD_SERVER = """import socket,ssl,sys,threading,json,hashlib,time,re
port=int(sys.argv[1]);d='/guard-record-transport/'
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(d+'server.pem',d+'server-key.pem');ctx.load_verify_locations(d+'ca.pem');ctx.verify_mode=ssl.CERT_REQUIRED
srv=socket.create_server(('0.0.0.0',port))
def serve(conn):
 try:
  conn.settimeout(10)
  with ctx.wrap_socket(conn,server_side=True) as tls:
   line=b''
   while not line.endswith(b'\\n') and len(line)<128:
    chunk=tls.recv(128)
    if not chunk:break
    line+=chunk
   if re.fullmatch(b'guard-record [0-9a-f]{32}\\n',line):
    print(json.dumps(dict(schema='guard-record-lab-received/1',nonce_sha256=hashlib.sha256(line[13:-1]).hexdigest(),peer_certificate_sha256=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest(),received_at_epoch_ms=time.time_ns()//1000000)),flush=True)
    tls.sendall(b'guard-ack '+line[13:])
 except Exception:pass
 finally:conn.close()
while True:
 conn,_=srv.accept();threading.Thread(target=serve,args=(conn,),daemon=True).start()
"""


def _openssl(stock, *args):
    stock.command("openssl", *map(str, args), limit=65536, timeout=28)


def record_transport_assets(stock, folder):
    """Lab CA plus per-Pod certificates; each Pod gets only its own files (engine user, 0400 keys)."""
    root = _owned_directory(folder / "record-transport", 0o700)
    ca = _owned_directory(root / "ca", 0o700)
    _openssl(stock, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", ca / "ca-key.pem", "-out", ca / "ca.pem", "-days", 2, "-subj", "/CN=guard-lab-ca",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    def leaf(name, destination, stem):
        key, request, ext = destination / f"{stem}-key.pem", ca / f"{stem}-{name}.csr", ca / f"{stem}-{name}.ext"
        ext.write_text(f"subjectAltName=DNS:{name}\nbasicConstraints=CA:FALSE\n", encoding="ascii")
        _openssl(stock, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-keyout", key, "-out", request, "-subj", f"/CN={name}")
        _openssl(stock, "x509", "-req", "-in", request, "-CA", ca / "ca.pem", "-CAkey", ca / "ca-key.pem",
                 "-set_serial", "0x" + os.urandom(8).hex(), "-days", 2, "-extfile", ext, "-out", destination / f"{stem}.pem")

    dirs = {}
    for role in ("engine", "collector", "sink"):
        destination = _owned_directory(root / role, 0o755)
        (destination / "ca.pem").write_bytes((ca / "ca.pem").read_bytes())
        if role != "engine":
            leaf(RECORD_NAMES[role], destination, "server")
        if role != "sink":
            leaf(RECORD_NAMES[role], destination, "client")
        for path in destination.iterdir():
            os.chown(path, ENGINE_UID, 0)
            path.chmod(0o400 if path.name.endswith("-key.pem") else 0o444)
        dirs[role] = destination
    return dirs


def record_pods(stock, run, image, dirs):
    pods = []
    for role, label in RECORD_ROLES.items():
        pods.append({"apiVersion": "v1", "kind": "Pod", "metadata": {
            "name": label, "namespace": run, "labels": {"app": label, "guard.run": run, stock.LABEL: run}},
            "spec": {"serviceAccountName": "default", "automountServiceAccountToken": False,
                     "enableServiceLinks": False, "restartPolicy": "Never",
                     "containers": [{"name": role, "image": image, "imagePullPolicy": "Never",
                                     "command": ["python3", "-I", "-S", "-B", "-u", "-c", RECORD_SERVER,
                                                 str(RECORD_PORTS[role])],
                                     "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True,
                                                         "runAsUser": ENGINE_UID, "runAsGroup": 0},
                                     "resources": {"limits": {"cpu": "200m", "memory": "128Mi"}},
                                     "volumeMounts": [{"name": "record-transport", "mountPath": RECORD_DIR,
                                                       "readOnly": True}]}],
                     "volumes": [{"name": "record-transport",
                                  "hostPath": {"path": str(dirs[role]), "type": "Directory"}}]}})
    return pods


def record_network_policies(stock, run):
    """Engine → collector and collector → sink only; everything else stays denied."""
    def select(app):
        return {"matchLabels": {"app": app, "guard.run": run}}
    engine, collector, sink = select(stock.ROLE_LABELS["engine"]), select(RECORD_ROLES["collector"]), select(RECORD_ROLES["sink"])
    to_collector = [{"protocol": "TCP", "port": RECORD_PORTS["collector"]}]
    to_sink = [{"protocol": "TCP", "port": RECORD_PORTS["sink"]}]
    return {
        "record-engine-egress": {"podSelector": engine, "policyTypes": ["Egress"],
                                 "egress": [{"to": [{"podSelector": collector}], "ports": to_collector}]},
        "record-collector-ingress": {"podSelector": collector, "policyTypes": ["Ingress"],
                                     "ingress": [{"from": [{"podSelector": engine}], "ports": to_collector}]},
        "record-collector-egress": {"podSelector": collector, "policyTypes": ["Egress"],
                                    "egress": [{"to": [{"podSelector": sink}], "ports": to_sink}]},
        "record-sink-ingress": {"podSelector": sink, "policyTypes": ["Ingress"],
                                "ingress": [{"from": [{"podSelector": collector}], "ports": to_sink}]},
    }


def prepare_assets(folder, *, command=None):
    """Create a NEW Linux node directory only when explicitly called by the operator.

    Private CA and keys stay on that node, outside the evidence bundle. No kube API.
    """
    if os.name != 'posix' or not Path(folder).is_absolute() or Path(folder).is_symlink():
        raise ValueError('RECORD_TRANSPORT_NODE_DIRECTORY_INVALID')

    def invoke(*argv, limit, timeout):
        result = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)
        if result.returncode or len(result.stdout) + len(result.stderr) > limit:
            raise ValueError('RECORD_TRANSPORT_CERTIFICATE_PREPARATION_FAILED')

    return record_transport_assets(SimpleNamespace(command=command or invoke), Path(folder))


def render_receivers(*, namespace, run_id, node, image, directories):
    """Render assets for environment S's existing namespace and separate run label."""
    from guard.runtime.kubernetes_binding import NAME, PIN
    if (type(namespace) is not str or not NAME.fullmatch(namespace)
            or type(node) is not str or not NAME.fullmatch(node)
            or type(run_id) is not str or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', run_id)
            or type(image) is not str or not PIN.fullmatch(image)
            or set(directories) != {'engine', 'collector', 'sink'}
            or any(not Path(path).is_absolute() for path in directories.values())):
        raise ValueError('RECORD_TRANSPORT_RENDER_INPUT_INVALID')
    stock = SimpleNamespace(LABEL='byul.lab/run', ROLE_LABELS={'engine': 'serving-engine'})
    pods = record_pods(stock, run_id, image, directories)
    for pod in pods:
        pod['metadata']['namespace'] = namespace
        pod['spec']['nodeName'] = node
        container = pod['spec']['containers'][0]
        container['securityContext'].update(readOnlyRootFilesystem=True, capabilities={'drop': ['ALL']},
                                           seccompProfile={'type': 'RuntimeDefault'})
    policies = [{'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
                 'metadata': {'name': name, 'namespace': namespace, 'labels': {'guard.run': run_id}}, 'spec': spec}
                for name, spec in record_network_policies(stock, run_id).items()]
    return {'pods': pods, 'network_policies': policies,
            'engine_volume': {'name': 'record-transport', 'hostPath': {'path': str(directories['engine']), 'type': 'Directory'}},
            'engine_mount': {'name': 'record-transport', 'mountPath': RECORD_DIR, 'readOnly': True},
            'scope': 'synthetic-record-lab-receivers', 'runtime_path_verified': False}


def bind_target(target, env, *, namespace, pods):
    """Bind SAVED Pod observations after the main session deploys the lab assets.

    Returns a separate target; the original target and environment stay unchanged.
    """
    KubernetesHTTP(target, env, duration=1, profile=REQUEST_BINDING_PROFILE)
    if target.get('lab') is not False or 'record_transport' in target or set(pods) != {'collector', 'sink'}:
        raise ValueError('RECORD_TRANSPORT_BINDING_INVALID')
    engine = target['kubernetes']['engine']
    run_id = target['kubernetes']['run_id']
    if (namespace.get('kind') != 'Namespace' or namespace['metadata'].get('name') != engine['namespace']
            or any(pod.get('kind') != 'Pod' for pod in pods.values())):
        raise ValueError('RECORD_TRANSPORT_BINDING_INVALID')
    bindings = {}
    for role, pod in pods.items():
        binding = _binding(pod, namespace, role, RECORD_ROLES[role])
        verify_owned_pod(pod, namespace['metadata'], binding, run_id)
        if any(binding[key] != engine[key] for key in ('namespace', 'namespace_uid', 'node', 'image')):
            raise ValueError('RECORD_TRANSPORT_BINDING_INVALID')
        bindings[role] = binding
    if len({row['pod_uid'] for row in (engine, *bindings.values())}) != 3:
        raise ValueError('RECORD_TRANSPORT_BINDING_INVALID')
    segments = []
    for sender, receiver in (('engine', 'collector'), ('collector', 'sink')):
        segments.append({'name': sender + '-' + receiver, 'container': sender,
            'host': bindings[receiver]['pod_ip'], 'port': RECORD_PORTS[receiver],
            'server_name': RECORD_NAMES[receiver], 'wrong_server_name': RECORD_WRONG_NAME,
            'ca_file': RECORD_DIR + '/ca.pem', 'client_cert': RECORD_DIR + '/client.pem',
            'client_key': RECORD_DIR + '/client-key.pem'})
    result = deepcopy(target)
    result['record_transport'] = {'pods': bindings, 'segments': segments}
    return result, {'target_sha256': sha256_hex(canonical_json(result)), 'environment_sha256': env.ref().sha256,
                    'scope': 'synthetic-record-lab-receivers', 'runtime_path_verified': False,
                    'receiver_bindings_sha256': sha256_hex(canonical_json(bindings))}
