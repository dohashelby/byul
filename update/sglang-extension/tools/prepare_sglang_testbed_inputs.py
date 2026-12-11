"""Generate release-specific test settings and run real local Gateway role controls."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import yaml

from guard_sglang.native_c.owned_support import probe_owned_api
from guard_sglang.native_c.usage_support import probe_usage_interfaces
from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp, load_policy
from serving_runtime.gateway.auth import token_digest
from serving_runtime.gateway.backend import BackendConfig


RELEASES = {'0.5.23':'candidate','0.5.22':'baseline'}
DEPLOY = 'output/sglang-env-s-prelaunch-example-20261202/workloads'
POLICY = Path(__file__).resolve().parents[3]/'runtime/examples/mvp/policy-v1.2-default-sampling.json'


def body(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def digest(value):
    return sha256(value).hexdigest()


def save(directory, name, content):
    encoded = body(content)
    (directory/name).write_bytes(encoded)
    return {'file':name,'sha256':digest(encoded)}


def real_gateway(version):
    with tempfile.TemporaryDirectory(prefix='sglang-owned-cpu-gateway-') as temp:
        root = Path(temp)
        roles = {'probe-reader':'viewer','inference-control':'inference'}
        credentials = {actor:secrets.token_urlsafe(32) for actor in roles}
        auth = {'schema_version':'runtime-auth/1.0','auth_ref':f'EXAMPLE-isolated-input-{version}',
                'principals':[{'principal_id':actor,'roles':[role],'token_sha256':token_digest(credentials[actor])}
                              for actor,role in roles.items()],
                'route_roles':{'GET /api/*':['viewer'],'POST /v1/chat/completions':['inference']}}
        path = root/'auth.json'
        with open(path,'xb',opener=lambda f,flags: os.open(f,flags,0o600)) as stream:
            stream.write(body(auth))
        cfg = MVPConfig(backend='sglang',host='127.0.0.1',gateway_port=0,data_dir=temp,
                        backend_config_path=str(root/'fixture-only'),auth_config_path=str(path),policy_path=str(POLICY))
        backend = replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang')
        app = GatewayApp(cfg,load_policy(POLICY),backend_config=backend).start()
        reports = []
        try:
            host, port = app.address
            if host != '127.0.0.1':
                raise RuntimeError('The CPU gateway must listen on loopback only')
            for actor, expected in (('probe-reader',200),('inference-control',403),(None,401)):
                nonce = secrets.token_hex(16)
                headers = {'X-Request-ID':nonce}
                if actor is not None:
                    headers['Authorization'] = 'Bearer '+credentials[actor]
                request = Request(f'http://{host}:{port}/api/status',headers=headers)
                try:
                    with urlopen(request,timeout=5) as response:
                        code = response.status
                except HTTPError as error:
                    code = error.code
                    error.close()
                reports.append({'actor':actor,'role':roles.get(actor),'request_id':nonce,'status':code,'expected':expected})
        finally:
            app.stop()
        if any(r['status']!=r['expected'] for r in reports):
            raise RuntimeError(f'Unexpected Gateway controls: {reports}')
        return {'version':version,'route':'GET /api/status','cases':reports,'auth_config_sha256':digest(body(auth)),
                'auth_policy_sha256':digest(POLICY.read_bytes()),'listener_stopped':app._server is None,
                'full_gateway_engine_binding_verified':False,'actual_engine_started':False}


def stored_overlay(workspace, version, release, owned):
    base_path=workspace/DEPLOY/f'{release}-engine.deployment.yaml'
    source=base_path.read_bytes()
    template=yaml.safe_load(source)
    engine,=[row for row in template['spec']['template']['spec']['containers'] if row['name']=='engine']
    launch=engine['args']
    if owned.get('source_declared_store_default') is not False or any(arg.split('=',1)[0]=='--enable-response-store' for arg in launch):
        raise RuntimeError('The fixed release default or stored-response input changed')
    return {'schema':'guard-sglang-stored-release-input-preview/1','version':version,'enabled_flag':'--enable-response-store',
            'base_manifest_sha256':digest(source),'engine_image':engine['image'],
            'namespace':f"byul-sglang-stored-{version.replace('.','')}",
            'engine_container':{'name':'engine','image':engine['image'],'args':[*launch,'--enable-response-store']},
            'subject_slots':[{'purpose':'owner','binding':None},{'purpose':'other-approved-test-subject','binding':None}],
            'effective_engine_setting_verified':False,'selected_fixture_contains_only_synthetic_content':True}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace',type=Path,required=True)
    p.add_argument('--source-fixtures',type=Path,required=True)
    p.add_argument('--evidence-dir',type=Path,required=True)
    args=p.parse_args()
    args.evidence_dir.mkdir(parents=True,exist_ok=False)
    records=[]
    for version,side in RELEASES.items():
        usage=probe_usage_interfaces(version,args.source_fixtures/'test_native_c_usage_sources'/version)
        owned=probe_owned_api(version,args.source_fixtures/'test_native_c_owned_api_sources'/version)
        if not (usage.get('source_bytes_verified') and owned.get('source_bytes_verified')):
            raise RuntimeError('The declared fixed-release source bytes did not match the reviewed catalog')
        records.append({'version':version,'req03':save(args.evidence_dir,f'{version}-gateway-role-input-and-result.json',real_gateway(version)),
                        'req06_static_support':save(args.evidence_dir,f'{version}-stored-response-source-support.json',owned),
                        'req06_overlay':save(args.evidence_dir,f'{version}-stored-response-input.json',stored_overlay(args.workspace,version,side,owned)),
                        'obs04_obs05_static_support':save(args.evidence_dir,f'{version}-usage-source-support.json',usage)})
    save(args.evidence_dir,'summary.json',{'schema':'guard-sglang-testbed-generated-inputs/1','actual_engine_started':False,'rows':records})
    print(f'Prepared and verified Gateway inputs and source-bound overlays for {", ".join(RELEASES)}.')


if __name__ == '__main__':
    main()
