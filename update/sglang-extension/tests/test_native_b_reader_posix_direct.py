"""Actual owned reader/proc/file ABI on a private EXAMPLE child, no engine."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()


def main():
    if sys.platform!='linux':raise RuntimeError('OWNED_LINUX_REQUIRED')
    receipt_path,template_path,output=map(Path,sys.argv[1:])
    receipt=json.loads(receipt_path.read_bytes());template=template_path.read_bytes()
    assert receipt['schema']=='guard-sglang-passive-startup-session/1'
    assert hashlib.sha256(template).hexdigest()=='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11'
    settings='initialization-settings.json';session=receipt['session']
    rendered=template.decode()
    for token,value in {'__GUARD_SESSION__':session,'__GUARD_SETTINGS_SHA256__':receipt['assets'][settings]['sha256'],
            '__GUARD_ACTION__':'read','__GUARD_SETTINGS_NAME__':settings,
            '__GUARD_CAPTURE_SCHEMA__':'guard-sglang-initialization-recording-capture/1'}.items():
        assert rendered.count(token)==1;rendered=rendered.replace(token,repr(value))
    scope={'__name__':'_owned_native_b_reader_ABI'}
    exec(compile(rendered,'EXAMPLE-unchanged-owned-reader','exec'),scope)
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-reader-'))
    # Only this private fixture root changes. Deployment source remains pinned
    # to /guard-lifecycle; this test is not a deployment authentication result.
    scope['ROOT']=root
    (root/'data').mkdir(mode=0o700);directory=root/'data'/session;directory.mkdir(mode=0o700)
    raw=canonical({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})
    assert hashlib.sha256(raw).hexdigest()==receipt['assets'][settings]['sha256']
    (root/settings).write_bytes(raw)
    ready_read,ready_write=os.pipe();done_read,done_write=os.pipe()
    child=os.fork()
    if child==0:
        os.close(ready_read);os.close(done_write)
        try:
            actor=scope['context'](os.getpid());start={'schema':'guard-sglang-native-initialization-events/1',
                'profile':receipt['profile'],'commit':receipt['source_commit_claim'],'session':session,
                'settings_sha256':receipt['assets'][settings]['sha256'],
                'sensor_sha256':receipt['assets']['guard_initialization_sensor.py']['sha256'],
                'context':actor,'producer_authenticated':False}
            wire=b'';previous='0'*64
            for seq,(event,payload) in enumerate([('START',start),('END',{'reason':'SEALED'})]):
                line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':time.monotonic_ns(),
                    'previous_sha256':previous})+b'\n';wire+=line;previous=hashlib.sha256(line).hexdigest()
            name=f"pid-{actor['pid']}-{actor['start_ticks']}.jsonl"
            fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(wire);stream.flush();os.fsync(stream.fileno())
            os.write(ready_write,b'Y');os.close(ready_write)
            os.read(done_read,1)
            os._exit(0)
        except BaseException:os._exit(1)
    os.close(ready_write);os.close(done_read)
    try:
        assert os.read(ready_read,1)==b'Y';os.close(ready_read)
        fd=os.open(directory/'SEALED',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
        packet=scope['run']();row,=packet['files']
        assert packet['sealed_marker_verified'] and row['context_before']==row['context_after']
        assert row['context_before']['pid']==child and packet['reader_context']['pid']==os.getpid()
        assert row['same_executable_before'] and row['same_executable_after']
        assert stat.S_IMODE(packet['directory_identity'][3])==0o700
        assert stat.S_IMODE(row['identity'][3])==0o600
        path=output/f'owned-reader-example-{os.getpid()}.json'
        with path.open('x',encoding='utf-8') as stream:json.dump(packet,stream,sort_keys=True)
        report={'packet':str(path),'packet_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'receipt_sha256':hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
            'template_sha256':hashlib.sha256(template).hexdigest(),'example_only':True,
            'root_override_for_owned_fixture':True,'separate_current_child_verified':True,
            'actual_model_or_engine_observed':False,'live_source_authentication_verified':False,'gpu_execution':False}
        (output/f'owned-reader-example-{os.getpid()}-report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(report))
    finally:
        os.close(done_write);_,status=os.waitpid(child,0)
        if status!=0:raise RuntimeError('OWNED_EXAMPLE_CHILD_FAILED')


if __name__=='__main__':main()
