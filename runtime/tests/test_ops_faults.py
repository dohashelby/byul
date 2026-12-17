"""New failure contracts. Local HTTP/files/processes; no AWS, GPU, sensor or Kubernetes."""
from contextlib import ExitStack,closing
from datetime import datetime,timedelta,timezone
from hashlib import sha256
import http.client
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'runtime/src'),str(ROOT/'runtime'),str(ROOT/'runtime/tests')]
from tools import k8s_observation_feed as feed,gpu_status
from serving_runtime.observation.gpu_state import read_gpu_state
from serving_runtime.observation.observation_feed import ObservationFeed,ObservationFeedFailure
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.relay_protocol import validate_completion_stream
from test_mvp_request_boundaries import BackendConnection,BackendResponse
import test_mvp_stream as original_stream

class CompletionEvents(unittest.TestCase):
    start_pair=original_stream.StreamingHttpTests.start_pair
    final=staticmethod(original_stream.StreamingHttpTests.final)
    def test_multiline_completion_keeps_stream_audit_and_slots(self):
        _,app,data=self.start_pair(config_options={'max_concurrent_requests':1})
        for endpoint in ('completions','chat/completions'):
            for reason in ('stop','abort'):
                with self.subTest(endpoint=endpoint,reason=reason):
                    part='"text":"hello"' if endpoint=='completions' else '"delta":{"content":"hello"}'
                    payload=('data: {"id":"fixture",\n'+'data: "choices":[{"index":0,'+part+',"finish_reason":"'+reason+'"}]}\n\ndata: [DONE]\n\n').encode()
                    upstream=BackendConnection(BackendResponse([payload[i:i+2] for i in range(0,len(payload),2)],stream=True))
                    body={'model':'test-model','stream':True,'max_tokens':8}
                    body.update({'prompt':'local test'} if endpoint=='completions' else {'messages':[{'role':'user','content':'local test'}]})
                    with patch.object(BackendConfig,'connection',return_value=(upstream,'/fixture')):
                        with closing(http.client.HTTPConnection(*app.address,timeout=3)) as conn:
                            conn.request('POST','/v1/'+endpoint,json.dumps(body),{'Content-Type':'application/json'});response=conn.getresponse();rid=response.getheader('X-Request-ID');wire=response.read()
                        self.assertEqual(response.status,200,wire);self.assertEqual(wire,payload)
                        record=self.final(data,rid)
                    self.assertEqual(record['final_outcome'],'engine_aborted' if reason=='abort' else 'completed');self.assertTrue(upstream.closed)
                    deadline=time.monotonic()+1
                    while app._concurrency.status()['in_flight'] and time.monotonic()<deadline:threading.Event().wait(.005)
                    self.assertEqual(app._concurrency.status()['in_flight'],0)
    def test_buffered_validator_uses_complete_sse_events(self):
        good=b'data: {"id":"fixture",\ndata: "choices":[{"text":"ok"}]}\n\ndata: [DONE]\n\n'
        self.assertTrue(validate_completion_stream(good))
        for broken in [good+b'data: [DONE]\n\n',good+b'data: {"choices":[{"text":"late"}]}\n\n',good[:-2],good.replace(b'"ok"',b'1'),b'data: [DONE]\n\n',good.replace(b'\ndata: "choices"',b'\n\ndata: "choices"')]:
            self.assertFalse(validate_completion_stream(broken),broken)

class SnapshotFailure(unittest.TestCase):
    def test_duplicate_gpu_index_is_not_two_devices(self):
        row='0, NVIDIA L4, 37, 18120, 23034, 54, 71.52\n'
        with self.assertRaises(ValueError):gpu_status.parse(row+row)
    def test_host_snapshot_invalid_values_never_look_fresh(self):
        base={'schema_version':gpu_status.SCHEMA,'collected_at':datetime.now(timezone.utc).isoformat(),'state':'ok','reason':None,'gpus':gpu_status.parse('0, NVIDIA L4, 37, 18120, 23034, 54, 71.52\n')}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'gpu.json'
            for mutation in ('utilization','memory','duplicate','too_many','empty'):
                with self.subTest(mutation=mutation):
                    doc=json.loads(json.dumps(base))
                    if mutation=='utilization':doc['gpus'][0]['utilization_percent']=101
                    if mutation=='memory':doc['gpus'][0]['memory_used_mib']=30000
                    if mutation=='duplicate':doc['gpus']*=2
                    if mutation=='too_many':doc['gpus']=[{**doc['gpus'][0],'index':i} for i in range(17)]
                    if mutation=='empty':doc['gpus']=[]
                    path.write_text(json.dumps(doc));result=read_gpu_state(path);self.assertEqual(result['state'],'error',result);self.assertFalse(result['fresh']);self.assertEqual(result['gpus'],[])

class WriterRotation(unittest.TestCase):
    def wait(self,predicate):
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            if predicate():return
            threading.Event().wait(.01)
        self.fail('local subprocess did not produce data')
    def test_running_writer_rotation_reconnects_and_reader_deduplicates(self):
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);path=root/'hubble.jsonl';out=stack.enter_context(feed._open_append(path));err=stack.enter_context(feed._open_append(root/'stderr.log'))
            sample=json.loads((ROOT/'runtime/tests/fixtures/enforcement/hubble_flows.synthetic.jsonl').read_text().splitlines()[1]);sample['flow']['time']=datetime.now(timezone.utc).isoformat();line=json.dumps(sample)+'\n'
            child=feed._Child('hubble',lambda since:[sys.executable,'-u','-c','import sys,time;sys.stdout.write('+repr(line)+');sys.stdout.flush();time.sleep(60)'],out,err)
            group=feed._FeedGroup('hubble',feed_path=path,heartbeat_path=root/'heartbeat.json',gap_path=root/'gaps.jsonl',children=[child]);group.started_at=(datetime.now(timezone.utc)-timedelta(seconds=2)).isoformat()
            supervisor=feed._Supervisor([group],context='kind-local-fault',stop_requested=threading.Event());stack.callback(supervisor.stop);supervisor.start_group(group,since=None)
            self.wait(lambda:path.stat().st_size>0);supervisor.tick();supervisor.write()
            reader=ObservationFeed(kube_context='kind-local-fault',kind='hubble',path=path,data_dir=root/'data',data_origin='synthetic',environment='lab',run_id='rotation-local',heartbeat_path=group.heartbeat_path)
            first,_=reader.collect();self.assertEqual(first['accepted'],1);old=path.with_suffix('.jsonl.1');path.rename(old);path.touch(mode=0o600)
            supervisor.tick();supervisor.write();self.assertEqual(json.loads(group.heartbeat_path.read_text())['state'],'reconnecting')
            with self.assertRaises(ObservationFeedFailure):reader.collect()
            archived=old.read_bytes();group.next_attempt=0;supervisor.tick();self.wait(lambda:path.stat().st_size>0);supervisor.write();last,_=reader.collect()
            self.assertEqual(last['duplicates'],1,last);self.assertEqual(len(reader.store.read_all()[0]),1);self.assertEqual(old.read_bytes(),archived)
            closed=[json.loads(s) for s in group.gap_path.read_text().splitlines() if json.loads(s)['event']=='gap_closed'];self.assertEqual(closed[-1]['backfill'],'requested_unverified')
            supervisor.stop();self.assertEqual(json.loads(group.heartbeat_path.read_text())['state'],'stopped')
    def test_unsafe_append_target_is_rejected_without_chmod(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'preserve';source.write_text('existing');source.chmod(0o640);hard=root/'hard';os.link(source,hard)
            with self.assertRaises(OSError):feed._open_append(hard)
            self.assertEqual(source.stat().st_mode&0o777,0o640);self.assertEqual(source.read_text(),'existing')


class ReaderRewrite(unittest.TestCase):
    def test_copytruncate_refilled_before_poll_and_restart_keeps_new_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=root/'hubble.jsonl';base=json.loads((ROOT/'runtime/tests/fixtures/enforcement/hubble_flows.synthetic.jsonl').read_text().splitlines()[1]);now=datetime.now(timezone.utc);first={**base,'flow':{**base['flow'],'time':now.isoformat()}};second={**base,'flow':{**base['flow'],'time':(now+timedelta(milliseconds=1)).isoformat()}}
            heartbeat=root/'heartbeat.json';doc={'schema':feed.HEARTBEAT_SCHEMA,'kind':'hubble','feed_path':str(path),'started_at':(now-timedelta(seconds=1)).isoformat(),'updated_at':now.isoformat(),'state':'running','processes':[{'name':'hubble','running':True,'returncode':None}]};heartbeat.write_text(json.dumps(doc))
            def reader():return ObservationFeed(kube_context='kind-local-fault',kind='hubble',path=path,data_dir=root/'data',data_origin='synthetic',environment='lab',run_id='copytruncate-local',heartbeat_path=heartbeat)
            line1=json.dumps(first)+'\n';line2=json.dumps(second)+'\n';path.write_text(line1);original=reader();self.assertEqual(original.collect()[0]['accepted'],1)
            # Existing inode, different complete row, exactly the same byte length.
            self.assertEqual(len(line1),len(line2));path.write_text(line2);restored=reader();value,_=restored.collect();self.assertEqual(value['accepted'],1,value);self.assertEqual(value['mode'],'rewritten');self.assertEqual(len(restored.store.read_all()[0]),2)
            # A larger refill includes an already recorded row and a new row.
            third={**base,'flow':{**base['flow'],'time':(now+timedelta(milliseconds=2)).isoformat()}};path.write_text(line1+json.dumps(third)+'\n');value,_=restored.collect();self.assertEqual(value['accepted'],1,value);self.assertEqual(value['duplicates'],1);self.assertEqual(len(restored.store.read_all()[0]),3)



class ServiceEntry(unittest.TestCase):
    def test_script_and_module_entrypoints_with_service_pythonpath(self):
        for argv in ([sys.executable,'-B','tools/k8s_observation_feed.py','--help'],[sys.executable,'-B','-m','tools.k8s_observation_feed','--help']):
            with self.subTest(argv=argv):
                result=subprocess.run(argv,cwd=ROOT/'runtime',env={**os.environ,'PYTHONPATH':'src','PYTHONDONTWRITEBYTECODE':'1'},capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr);self.assertIn('--kube-context',result.stdout)
    def test_customer_overlay_carries_the_new_runtime_helper(self):
        import importlib.util
        source=ROOT/'runtime/deploy/gateway/customer/package.py';sys.path.insert(0,str(source.parent))
        try:
            spec=importlib.util.spec_from_file_location('customer_ops_package',source);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        finally:sys.path.pop(0)
        with tempfile.TemporaryDirectory() as tmp:
            destination=Path(tmp);module.overlay_sources(ROOT,destination)
            self.assertEqual((destination/'runtime/tools/feed_outputs.py').read_bytes(),(ROOT/'runtime/tools/feed_outputs.py').read_bytes())



class RelayCredentialRecovery(unittest.TestCase):
    wait = WriterRotation.wait

    def test_reauth_relay_replacement_and_loss_receipts_recover_without_duplication(self):
        import base64,importlib.util
        path=ROOT/'runtime/deploy/gateway/customer/collector_token_mirror.py';spec=importlib.util.spec_from_file_location('ops_token_mirror',path);mirror=importlib.util.module_from_spec(spec);spec.loader.exec_module(mirror)
        def token(seconds):
            body=base64.urlsafe_b64encode(json.dumps({'exp':int(time.time()+seconds)}).encode()).decode().rstrip('=');return 'local.'+body+'.synthetic-signature'
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);credential=root/'collector.kubeconfig';projected=root/'projected-token'
            baseline={'users':[{'name':'existing-collector','user':{'token':token(-30)}}],'clusters':[{'name':'fixed','cluster':{'server':'https://example.invalid','certificate-authority-data':'synthetic-pinned-ca'}}]};credential.write_text(json.dumps(baseline));credential.chmod(0o600)
            log=root/'hubble.jsonl';out=stack.enter_context(feed._open_append(log));err=stack.enter_context(feed._open_append(root/'stderr.log'));now=datetime.now(timezone.utc)
            flow=json.loads((ROOT/'runtime/tests/fixtures/enforcement/hubble_flows.synthetic.jsonl').read_text().splitlines()[1]);flow['flow']['time']=now.isoformat()
            loss={'lost_events':{'source':'HUBBLE_RING_BUFFER','num_events_lost':'7','cpu':2},'time':now.isoformat(),'node_name':'synthetic-node'}
            payload=json.dumps(flow)+'\n'+json.dumps(loss)+'\n'
            program="import base64,json,pathlib,sys,time;d=json.loads(pathlib.Path(sys.argv[1]).read_text());t=d['users'][0]['user']['token'];part=t.split('.')[1];exp=json.loads(base64.urlsafe_b64decode(part+'='*(-len(part)%4)))['exp'];sys.exit(23) if exp<=time.time() else None;sys.stdout.write(sys.argv[2]);sys.stdout.flush();time.sleep(60)"
            selected=['relay-old'];calls=[]
            def argv(since):calls.append((selected[0],since));return [sys.executable,'-u','-c',program,str(credential),payload]
            child=feed._Child('hubble',argv,out,err);group=feed._FeedGroup('hubble',feed_path=log,heartbeat_path=root/'heartbeat.json',gap_path=root/'gaps.jsonl',children=[child]);group.started_at=(now-timedelta(seconds=1)).isoformat();supervisor=feed._Supervisor([group],context='kind-local-fault',stop_requested=threading.Event());stack.callback(supervisor.stop)
            try:supervisor.start_group(group,since=None)
            except RuntimeError:supervisor._open_gap(group,[{'name':'hubble','returncode':23}])
            if group.state=='running':self.wait(lambda:child.returncode() is not None);supervisor.tick()
            supervisor.write();self.assertEqual(json.loads(group.heartbeat_path.read_text())['state'],'reconnecting')
            projected.write_text(token(30))
            with self.assertRaises(ValueError):mirror.sync(projected,credential)
            self.assertEqual(json.loads(credential.read_text()),baseline)
            projected.write_text(token(600));changed,lifetime=mirror.sync(projected,credential);self.assertTrue(changed);self.assertGreater(lifetime,500);self.assertEqual(json.loads(credential.read_text())['clusters'],baseline['clusters'])
            group.next_attempt=0;supervisor.tick();self.wait(lambda:log.stat().st_size>0);supervisor.write()
            def reader():return ObservationFeed(kube_context='kind-local-fault',kind='hubble',path=log,data_dir=root/'data',data_origin='synthetic',environment='lab',run_id='credential-recovery-local',heartbeat_path=group.heartbeat_path)
            first=reader();value,_=first.collect();self.assertEqual(value['accepted'],1);self.assertEqual(value['lost_events_total'],7);self.assertTrue(value['loss_detected'])
            # The old Relay dies. Rediscovery changes only the synthetic peer;
            # no IAM/RBAC mutation or live Kubernetes call is involved.
            child.process.terminate();child.process.wait(timeout=3);selected[0]='relay-new';supervisor.tick();supervisor.write();self.assertEqual(group.state,'reconnecting');group.next_attempt=0;size=log.stat().st_size;supervisor.tick();self.wait(lambda:log.stat().st_size>size);supervisor.write()
            restored=reader();value,_=restored.collect();self.assertEqual(value['duplicates'],2,value);self.assertEqual(value['lost_events_total'],7);self.assertEqual(len(restored.store.read_all()[0]),1);self.assertEqual(calls[-1][0],'relay-new');self.assertIsNotNone(calls[-1][1]);self.assertNotIn(json.loads(credential.read_text())['users'][0]['user']['token'],err.getvalue() if hasattr(err,'getvalue') else (root/'stderr.log').read_text())

if __name__=='__main__':unittest.main(verbosity=2)
