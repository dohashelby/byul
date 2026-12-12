"""Materialize and verify inputs for an isolated CPU prerequisite test.

The commands only create two uniquely named namespaces in the local Guard lab.
The two release labels identify the prepared inputs; no SGLang engine runs here.
"""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4


CONTEXT = 'kind-bob-guard-lab'
NODES = ('bob-guard-lab-worker','bob-guard-lab-control-plane')
IMAGE = 'docker.io/library/python:3.12-slim'
IMAGE_INDEX = 'sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704'
IMAGE_MANIFEST = 'sha256:e8a38829209aea82774882e5157e1f7c3e8c8393ff53a697b3580896e57f345c'
IMAGE_CONFIG = 'sha256:a33c10a97f11005523814c6eee013986119fe41f3122f444518117536675c8e1'
K = ('kubectl', '--context', CONTEXT, '--request-timeout=15s')
VERSIONS = {'0.5.23':'sha256:f7876bef696ccf9cf75a2bf7ccb82970f5fac577f082fb8ca95c9a59d2160eb5',
            '0.5.22':'sha256:5fc09edb6a0bb1d5b6992b543723c66d08f86d7a507e951e87e0d05db4ac766e'}
LABEL = 'guard.sglang.example/cpu-input-run'
ROLE = 'guard.sglang.example/cpu-input-role'
SERVER = '''from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == '/ready' else 404)
        self.end_headers()
    def log_message(self, *args):
        return
HTTPServer(('0.0.0.0', 8080), Handler).serve_forever()
'''
CLIENT = '''import http.client,json,socket,sys
target, address, case = sys.argv[1:]
result = {'case': case}
try:
    result['dns'] = sorted({r[4][0] for r in socket.getaddrinfo(target,8080,socket.AF_INET,socket.SOCK_STREAM)})
except OSError as error:
    result['dns_error'] = type(error).__name__
conn = http.client.HTTPConnection(address,8080,timeout=3)
try:
    conn.request('GET','/ready')
    result['http_status'] = conn.getresponse().status
except OSError as error:
    result['connect_error'] = type(error).__name__
finally:
    conn.close()
print(json.dumps(result))
'''


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def digest(value):
    return sha256(value).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def cmd(args, *, body=None, timeout=25, check=True):
    p = subprocess.run((*K, *args), input=body, capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(p.stderr.decode(errors='replace').strip() or f'kubectl exited {p.returncode}')
    return p


def query(*args):
    return json.loads(cmd((*args,'-o','json')).stdout)


def create(obj):
    return json.loads(cmd(('create','-f','-','-o','json'),body=canonical(obj)).stdout)


def sandbox_object(namespace, name, role, run, node, *, server=False):
    container = {'name':'fixture','image':IMAGE,'imagePullPolicy':'Never','command':['python','-B','-c'],
                 'args':[SERVER if server else 'import time; time.sleep(600)'],
                 'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},
                 'resources':{'requests':{'cpu':'20m','memory':'24Mi'},'limits':{'cpu':'200m','memory':'96Mi'}}}
    if server:
        container.update(ports=[{'containerPort':8080}], readinessProbe={'httpGet':{'path':'/ready','port':8080},'periodSeconds':2})
    pod = {'automountServiceAccountToken':False,'restartPolicy':'Never','activeDeadlineSeconds':600,
           'nodeSelector':{'kubernetes.io/hostname':node},'securityContext':{
                'runAsUser':2000,'runAsGroup':2000,'runAsNonRoot':True,'seccompProfile':{'type':'RuntimeDefault'}},
           'containers':[container]}
    if node == NODES[1]:
        pod['tolerations'] = [{'key':'node-role.kubernetes.io/control-plane','operator':'Exists','effect':'NoSchedule'}]
    return {'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':namespace,'labels':{LABEL:run,ROLE:role}},'spec':pod}


def manifests(namespace, run, node):
    def policy(name, spec):
        return {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy',
                'metadata':{'name':name,'namespace':namespace,'labels':{LABEL:run}},'spec':spec}
    def port(number, protocol='TCP'):
        return {'port':number,'protocol':protocol}
    sel = lambda role: {'matchLabels':{LABEL:run,ROLE:role}}
    peers = [{'podSelector':sel('receiver')}]
    dns = [{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},
            'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}]
    return [policy('default-deny',{'podSelector':{},'policyTypes':['Ingress','Egress']}),
            policy('client-egress',{'podSelector':{'matchLabels':{LABEL:run},'matchExpressions':[{'key':ROLE,'operator':'In',
                'values':['allowed','blocked']}]},'policyTypes':['Egress'],'egress':[{'to':peers,'ports':[port(8080)]},
                    {'to':dns,'ports':[port(53,'UDP'),port(53)]}]}),
            policy('receiver-ingress',{'podSelector':sel('receiver'),'policyTypes':['Ingress'],
                'ingress':[{'from':[{'podSelector':sel('allowed')}],'ports':[port(8080)]}]}),
            {'apiVersion':'v1','kind':'Service','metadata':{'name':'receiver','namespace':namespace,'labels':{LABEL:run}},
             'spec':{'type':'ClusterIP','selector':sel('receiver')['matchLabels'],'ports':[port(8080)]}},
            sandbox_object(namespace,'receiver','receiver',run,node,server=True),
            sandbox_object(namespace,'allowed','allowed',run,node),sandbox_object(namespace,'blocked','blocked',run,node)]


def verify_local_context(node_name):
    config = json.loads(cmd(('config','view','--minify','-o','json')).stdout)
    server, = [item['cluster']['server'] for item in config['clusters']]
    if not server.startswith(('https://127.0.0.1:', 'https://localhost:')):
        raise RuntimeError('The explicit local lab context must resolve to loopback')
    node = query('get','node',node_name)
    if not any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in node['status']['conditions']):
        raise RuntimeError('The local fixture worker must be ready')
    cilium, = [p for p in query('-n','kube-system','get','pods','-l','k8s-app=cilium')['items']
               if p['spec'].get('nodeName') == node_name and p['status'].get('phase') == 'Running']
    return cilium['metadata']['name'], node['metadata']['uid']


def evidence_file(root, name, raw):
    p = root / name
    p.write_bytes(raw)
    return {'file':name,'sha256':digest(raw),'bytes':len(raw)}


def probe(namespace, source, address):
    target = f'receiver.{namespace}.svc.cluster.local.'
    return json.loads(cmd(('-n',namespace,'exec',source,'--','python','-B','-c',CLIENT,target,address,source),timeout=16).stdout)


def collect_flows(namespace, source, started, cilium, root, version):
    result = cmd(('-n','kube-system','exec',cilium,'-c','cilium-agent','--','hubble','observe',
                  '--server','unix:///var/run/cilium/hubble.sock','--from-pod',f'{namespace}/{source}',
                  '--since',started,'--last','80','-o','json'),check=False,timeout=19)
    log = evidence_file(root,f'{version}-{source}-hubble.jsonl',result.stdout)
    if result.returncode:
        return {'records':0,'original':log,'capture_error':result.stderr.decode(errors='replace').strip()}
    flows = [obj.get('flow',obj) for obj in map(json.loads,result.stdout.splitlines())]
    same = [f for f in flows if f.get('source',{}).get('namespace')==namespace and f.get('source',{}).get('pod_name')==source]
    endpoint = [f for f in same if f.get('destination',{}).get('namespace')==namespace
                and f.get('destination',{}).get('pod_name')=='receiver'
                and f.get('l4',{}).get('TCP',{}).get('destination_port')==8080]
    return {'records':len(same),'receiver_verdicts':sorted({f.get('verdict','') for f in endpoint}),'original':log}


def run_version(version, image, ticket, cilium, node, node_uid, out, retain):
    run = ticket + '-' + version.replace('.','')
    namespace = 'byul-guard-input-' + run
    template = manifests(namespace,run,node)
    result = {'version':version,'engine_digest_for_handoff':image,'namespace':namespace,'node':node,'node_uid':node_uid,
              'fixture_image':IMAGE,'fixture_image_index_digest':IMAGE_INDEX,'fixture_expected_config_digest':IMAGE_CONFIG,
              'actual_sglang_started':False,
              'whole_check_verified':False,'planned_inputs':evidence_file(out,f'{version}-kubernetes-inputs.json',canonical(template))}
    uid = None
    try:
        ns = create({'apiVersion':'v1','kind':'Namespace','metadata':{'name':namespace,'labels':{
            LABEL:run,'pod-security.kubernetes.io/enforce':'restricted'}}})
        uid = result['namespace_uid'] = ns['metadata']['uid']
        controls = [obj for obj in template if obj['kind']=='Pod' and obj['metadata']['name']!='receiver']
        for obj in template:
            if obj not in controls:
                create(obj)
        result['startup_stage']='receiver_pod_pending'
        cmd(('-n',namespace,'wait','--for=condition=Ready','pod/receiver','--timeout=60s'),timeout=68)
        result['startup_stage']='receiver_pod_ready'
        for obj in controls:
            create(obj)
        cmd(('-n',namespace,'wait','--for=condition=Ready','pod/allowed','pod/blocked','--timeout=55s'),timeout=65)
        result['startup_stage']='all_fixture_pods_ready'
        pods = query('-n',namespace,'get','pods')['items']
        result['actual_pods'] = {p['metadata']['name']:{'uid':p['metadata']['uid'],'node':p['spec']['nodeName'],
            'image_id':p['status']['containerStatuses'][0]['imageID']} for p in pods}
        acceptable = (IMAGE_INDEX,IMAGE_MANIFEST,IMAGE_CONFIG)
        if not all(p['image_id'].endswith(acceptable) for p in result['actual_pods'].values()):
            raise RuntimeError('Fixture container image ID does not match the prepared Docker image')
        service = query('-n',namespace,'get','service','receiver')
        address = service['spec']['clusterIP']
        result['actual_service'] = {'uid':service['metadata']['uid'],'name':'receiver','port':8080,'cluster_ip':address}
        active = query('-n',namespace,'get','networkpolicy')['items']
        result['applied_network_policy_sha256'] = digest(canonical(sorted((p['metadata']['name'],p['spec']) for p in active)))
        started = now()
        result['probe'] = {source:probe(namespace,source,address) for source in ('allowed','blocked')}
        if result['probe']['allowed'].get('http_status') != 204:
            raise RuntimeError('The allowed flow did not reach the receiver')
        dns_verified = all(address in result['probe'][source].get('dns',[]) for source in ('allowed','blocked'))
        result['hubble'] = {source:collect_flows(namespace,source,started,cilium,out,version) for source in ('allowed','blocked')}
        result.update(dns_verified=dns_verified,
                      allowed_flow_observed='FORWARDED' in result['hubble']['allowed'].get('receiver_verdicts',[]),
                      denied_flow_observed='DROPPED' in result['hubble']['blocked'].get('receiver_verdicts',[]),
                      denied_probe_did_not_connect='connect_error' in result['probe']['blocked'])
    except (RuntimeError,subprocess.SubprocessError,ValueError,KeyError) as error:
        result['error']=str(error)
    finally:
        if uid is not None and not retain:
            current = query('get','namespace',namespace)
            if current['metadata']['uid'] == uid and current['metadata']['labels'].get(LABEL) == run:
                removed = cmd(('delete','namespace',namespace,'--wait=true','--timeout=70s'),timeout=78,check=False)
                result['namespace_cleanup_confirmed'] = removed.returncode == 0
            else:
                result['namespace_cleanup_confirmed'] = False
        if uid is not None and retain:
            result['namespace_retained'] = True
        evidence_file(out,f'{version}-run.json',canonical(result))
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-dir',type=Path,required=True)
    parser.add_argument('--node',choices=NODES,default=NODES[0])
    parser.add_argument('--retain',action='store_true',help='Keep the dedicated trial namespaces for diagnosis.')
    args=parser.parse_args()
    args.evidence_dir.mkdir(parents=True,exist_ok=False)
    cilium,node_uid=verify_local_context(args.node)
    ticket=uuid4().hex[:10]
    results=[run_version(ver,image,ticket,cilium,args.node,node_uid,args.evidence_dir,args.retain) for ver,image in VERSIONS.items()]
    report={'schema':'guard-sglang-local-cpu-input-lab/1','context':CONTEXT,'started_gpu':False,'rows':results}
    evidence_file(args.evidence_dir,'summary.json',canonical(report))
    print(canonical(report).decode())
    if not all(r.get('dns_verified') and r.get('allowed_flow_observed') and r.get('denied_flow_observed')
               and r.get('denied_probe_did_not_connect') for r in results):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
