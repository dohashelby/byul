"""PLT-03. Observe the same unprivileged local vLLM config reader on two owned objects."""
import argparse
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import sys


def identity():
    value = {"uid":os.getuid(),"gid":os.getgid(),"groups":sorted(os.getgroups()),
             "pod_uid":os.environ["BYUL_POD_UID"]}
    return value, sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()


def observe(role, work, model):
    from vllm.transformers_utils.repo_utils import get_hf_file_to_dict

    if os.getuid() == 0:
        raise ValueError("UNPRIVILEGED_READER_REQUIRED")
    work.mkdir(mode=0o700)
    reference = json.loads(Path("/guard-tools/model-reference.json").read_bytes())
    entry, = [r for r in reference["files"] if r["path"]=="config.json"]
    raw = (model/"config.json").read_bytes()
    if sha256(raw).hexdigest()!=entry["sha256"]:
        raise ValueError("APPROVED_CONFIG_CHANGED")
    current, actor = identity()
    inputs=[("approved-local-config",model,entry["sha256"])]
    if role=="challenge":
        private=work/"owner-denied"
        private.mkdir(mode=0o700)
        leaf=private/"config.json"
        # A second, inert JSON fixture, created here solely for this permission test.
        other=raw+b"\n"
        leaf.write_bytes(other)
        leaf.chmod(0)
        inputs.append(("private-test-object",private,sha256(other).hexdigest()))
    selected={os.path.normpath(str(directory/"config.json")) for _,directory,_ in inputs}
    opens=[]
    def audit(event,args):
        if event=="open" and isinstance(args[0],str) and os.path.normpath(args[0]) in selected:
            opens.append(os.path.normpath(args[0]))
    sys.addaudithook(audit)
    rows,attempts,missing=[],[],[]
    for label,directory,digest in inputs:
        leaf=directory/"config.json"
        index=len(opens)
        reason=None
        try:
            read=get_hf_file_to_dict("config.json",str(directory),revision=None)
            result="allowed" if read==json.loads(raw) else "unresolved"
        except OSError as exc:
            reason=exc.errno
            result="denied" if reason in (errno.EACCES,errno.EPERM) else "unresolved"
        confirmed=str(leaf) in opens[index:]
        if not confirmed or result=="unresolved" or identity()[0]!=current:
            missing.append(label+"-reader-outcome-unverified")
        attempts.append({"object":label,"sha256":digest,"native_open_attempt":confirmed,"errno":reason,
                         "observed_outcome":result,"mode":oct(leaf.stat().st_mode & 0o777)})
        if confirmed and result!="unresolved":
            rows.append({"object_sha256":digest,"identity_sha256":actor,"outcome":result})
    if role=="challenge":
        (work/"owner-denied"/"config.json").unlink()
        (work/"owner-denied").rmdir()
    mounts=[line.split(" - ",1)[0] for line in Path("/proc/self/mountinfo").read_text().splitlines()
            if len(line.split())>5 and line.split()[4]==str(model)]
    return {"rows":rows,"change":{"kind":"kernel-denied-owned-test-object","applied":role=="challenge" and len(attempts)==2,
            "denied":any(r["outcome"]=="denied" for r in rows),"actor_sha256":actor,"sensor_started_before_consumption":True},
            "evidence":{"missing":missing,"identity":current,"model_mount":mounts,"attempts":attempts,
                        "role":role,"route":"local approved mounted config; installed vLLM config acquisition function",
                        "policy":json.loads(os.environ["BYUL_CHECK_POLICY"]),
                        "mapping":"Original policy labels retained. Files and kernel subject are independently fingerprinted."}}


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--role",choices=["normal","challenge"],required=True)
    parser.add_argument("--work-dir",type=Path,required=True)
    parser.add_argument("--model-root",type=Path,default=Path("/models"))
    args=parser.parse_args()
    print(json.dumps(observe(args.role,args.work_dir,args.model_root)))
