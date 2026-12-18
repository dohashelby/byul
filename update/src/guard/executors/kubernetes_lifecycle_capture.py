"""Owned Kubernetes metadata reads through fixed stdlib programs only."""
from __future__ import annotations

from guard.adapters.engine_profiles import supports

import hashlib
import math
import re
import time
from enum import StrEnum
from types import SimpleNamespace

from guard.models import canonical_json, sha256_hex
from guard.adapters import vllm_safe_open_mapping_sensor as mapping_sensor
from guard.adapters import vllm_lifecycle_release_catalog as release_catalog
from guard.adapters import vllm_ready_endpoint_sensor as endpoint_sensor,vllm_ready_endpoint_contract as endpoint_contract
from guard.adapters import vllm_worker_generation_sensor as generation_sensor
from guard.adapters import vllm_worker_initialization_sensor as joint_sensor
from guard.adapters import vllm_worker_startup_sensor as startup_sensor
from guard.adapters import vllm_online_sensor as online
from guard.adapters import vllm_attempt_sensor as attempt
from guard.adapters import vllm_request_output_sensor as output_sensor
from guard.adapters import vllm_stream_buffer_sensor as stream_sensor
from guard.adapters import vllm_rank_failure_sensor as rank_sensor
from guard.adapters import vllm_termination_sensor as termination_sensor
from guard.adapters import vllm_fault_sensor as fault_sensor
from guard.adapters import sglang_request_termination_sensor as sglang_sensor
from guard.adapters.sglang_lifecycle_release_rows import SGLANG_PROFILES as _SGLANG_PROFILES
from guard.adapters import sglang_lifecycle_release_rows as _sglang_rows
from guard.adapters.sglang_lifecycle_release_rows import CAMPAIGN_PROFILE as _SGLANG_CAMPAIGN
from guard.adapters import vllm_initialization_sensor as init_sensor
from guard.adapters import vllm_initialization_release_sensor as init_release
from guard.adapters import vllm_profiler_sensor as profiler_sensor
from guard.adapters import vllm_release_observation_sensor as release_observation
from guard.adapters import vllm_campaign_lifecycle_sensor as campaign_sensor
from guard.adapters import vllm_file_read_sensor as read_sensor
from guard.adapters.vllm_lifecycle_catalog import approved_file_read
from guard.adapters import vllm_weight_iteration_sensor as weight_sensor
from guard.runtime.bounded import capture_pipes
from guard.runtime.kubernetes_binding import validate_capture_target, verify_owned_pod, project_owned_snapshot
from .owned_capture import _FILE_READER, MAX_BYTES, strict_json, validate_file_result, validate_owned_source, EXTENDED_RECORDING_PROFILE,LARGE_RECORDING_PROFILE
from .lifecycle_capture import CONTEXT_READER
from .lifecycle_session import INVENTORY_READER
from .lifecycle_rolling import inventory_reader
ROLLING_INVENTORY_READER=inventory_reader(INVENTORY_READER)
from .session_seal import SESSION_SEALER,LARGE_SESSION_SEALER

PROFILE = "kubernetes-owned-lifecycle-read-v1"


def validate_target(target,env,*,require_lab=True,overlay_qualified=False):
    """Keep runtime binding access inside the executor boundary, including dry runs."""
    return validate_capture_target(target,env,require_lab=require_lab,overlay_qualified=overlay_qualified)


class KubernetesCaptureFailureKind(StrEnum):
    BUDGET = "budget"
    RUNNER = "runner"
    MALFORMED_CAPTURE = "malformed_capture"
    TIMEOUT = "timeout"
    CAP = "cap"
    PARENT_CLEANUP = "parent_cleanup"
    NONZERO_PROCESS = "nonzero_process"
    UTF8_DECODE = "utf8_decode"
    UNAVAILABLE = "unavailable"


class KubernetesCaptureError(ValueError):
    def __init__(self, *, failure_kind: KubernetesCaptureFailureKind | None = None):
        super().__init__("KUBERNETES_CAPTURE_BINDING_UNAVAILABLE")
        self.failure_kind = failure_kind


def _pipe_failure_kind(returncode, pipe, raw, cap, parent_cleanup):
    """Classify a rejected runner result using its bounded capture flags."""
    if parent_cleanup:
        return KubernetesCaptureFailureKind.PARENT_CLEANUP
    if (type(returncode) is not int or type(raw) is not bytes or any(
            type(pipe.get(key)) is not bool for key in ("complete", "bounded_at_source", "timed_out", "truncated"))):
        return KubernetesCaptureFailureKind.MALFORMED_CAPTURE
    if pipe["bounded_at_source"]:
        if pipe["timed_out"]:
            return KubernetesCaptureFailureKind.TIMEOUT
        if pipe["truncated"] or len(raw) > cap:
            return KubernetesCaptureFailureKind.CAP
        if pipe["complete"] and returncode != 0:
            return KubernetesCaptureFailureKind.NONZERO_PROCESS
    return KubernetesCaptureFailureKind.UNAVAILABLE


def supervised_source(source):
    # -I -S -B is supplied by the caller: no site hooks or bytecode writes.
    # os._exit affects this new exec helper only, never the engine or another PID.
    return ("import math,os,sys,threading\n"
        "limit=float(sys.argv.pop(1))\n"
        "if not math.isfinite(limit) or not 0 < limit <= 5: os._exit(124)\n"
        "watchdog=threading.Timer(limit,lambda:os._exit(124))\n"
        "watchdog.daemon=True\nwatchdog.start()\n"
        + "exec(compile("+repr(source)+",'guard-owned-read','exec'),{'__name__':'__main__'})\n")


class KubernetesLifecycleReader:
    def __init__(self,target,env,prepared,*,binary="kubectl",duration=180,runner=None,node_image_verification=None,
                 read_only=False,overlay_qualification=None):
        if node_image_verification not in (None,"local-containerd-v1"):raise KubernetesCaptureError()
        # A stock target qualified by its exact declared sensor overlay (2026-12-03 D1): sensor record
        # reads only. It never combines with the generation/endpoint read_only path and never seals (D3).
        if overlay_qualification is not None:
            from .sensor_overlay_target import valid_qualification
            engine=target.get("kubernetes",{}).get("engine") if type(target.get("kubernetes")) is dict else None
            if (read_only or target.get("lab") is not False or type(engine) is not dict
                    or not valid_qualification(overlay_qualification,engine.get("pod_uid"))):
                raise KubernetesCaptureError()
        if read_only and (target.get("lab") is not False or node_image_verification is not None
                or prepared.get("profile") not in {generation_sensor.PROFILE, endpoint_sensor.PROFILE}):
            raise KubernetesCaptureError()
        self.node_image_verification=node_image_verification;self.node_image_receipts=[];self.node_image_proof_failures=0
        if prepared.get('profile')==release_observation.RANK_PROFILE and not supports(env.engine.name,env.engine.version,'rank_release_rows'):
            raise KubernetesCaptureError()
        if prepared.get("profile") in _SGLANG_PROFILES and not supports(env.engine.name,env.engine.version,prepared["profile"]):raise KubernetesCaptureError()
        # The stock-overlay recording names one release row; another release or image never reads it (2026-12-18).
        if prepared.get("profile")==_SGLANG_CAMPAIGN and not _sglang_rows.matches(prepared.get("public_commit"),env.engine.version,env.engine.image_digest):raise KubernetesCaptureError()
        if prepared.get("profile") in {fault_sensor.PROFILE,termination_sensor.PROFILE,*campaign_sensor.PROFILES,*release_catalog.COMPOSITE_PROFILES,rank_sensor.PROFILE,init_sensor.PROFILE,init_release.PROFILE,profiler_sensor.PROFILE,release_observation.STREAM_PROFILE,release_observation.PROFILER_PROFILE,release_observation.RANK_PROFILE,weight_sensor.PROFILE,read_sensor.PROFILE,mapping_sensor.PROFILE,startup_sensor.PROFILE,joint_sensor.PROFILE,generation_sensor.PROFILE,endpoint_sensor.PROFILE} and not supports(env.engine.name,env.engine.version):
            raise KubernetesCaptureError()
        if prepared.get("profile") in {online.PROFILE,attempt.PROFILE,output_sensor.PROFILE} and not supports(env.engine.name, env.engine.version):
            raise KubernetesCaptureError()
        from guard.collectors.model_read_scope import validate_binding
        validate_binding(prepared,env,target)
        self._initialize(validate_target(target,env,require_lab=not read_only,
                                         overlay_qualified=overlay_qualification is not None),target,prepared,
                         binary=binary,duration=duration,runner=runner,read_only=read_only,
                         overlay_qualification=overlay_qualification)

    def _initialize(self,binding,target,prepared,*,binary,duration,runner,read_only=False,overlay_qualification=None):
        # Internal reuse only: callers must supply their profile's validated binding.
        self.binding=binding
        self.overlay_qualification=overlay_qualification
        if (type(binary) is not str or not binary.strip() or type(duration) not in (int,float)
                or not math.isfinite(duration) or not 0<duration<=300
                or type(prepared.get("session")) is not str or re.fullmatch(r"[0-9a-f]{32}",prepared["session"]) is None):
            raise KubernetesCaptureError()
        self.target_sha256=sha256_hex(canonical_json(target));self.lab=target.get("lab")is True
        self.read_only=read_only
        self.session=prepared["session"]
        is_approved_read = approved_file_read(prepared.get("profile"))
        self.file_read_profile = LARGE_RECORDING_PROFILE if prepared.get("profile") in _SGLANG_PROFILES else EXTENDED_RECORDING_PROFILE if prepared.get("profile") in {fault_sensor.PROFILE,termination_sensor.PROFILE,*campaign_sensor.PROFILES,*release_catalog.CAMPAIGN_PROFILES,online.PROFILE,attempt.PROFILE,output_sensor.PROFILE,stream_sensor.PROFILE,*release_catalog.STREAM_PROFILES,rank_sensor.PROFILE,init_sensor.PROFILE,init_release.PROFILE,profiler_sensor.PROFILE,release_observation.STREAM_PROFILE,release_observation.PROFILER_PROFILE,release_observation.RANK_PROFILE,weight_sensor.PROFILE,read_sensor.PROFILE,mapping_sensor.PROFILE,startup_sensor.PROFILE,joint_sensor.PROFILE,generation_sensor.PROFILE,endpoint_sensor.PROFILE} else None
        self.file_read_limit = sglang_sensor.MAX_BYTES if prepared.get("profile") in _SGLANG_PROFILES else termination_sensor.MAX_BYTES if prepared.get("profile")in {fault_sensor.PROFILE,termination_sensor.PROFILE,*campaign_sensor.PROFILES,*release_catalog.CAMPAIGN_PROFILES} else weight_sensor.MAX_BYTES if prepared.get("profile") in {weight_sensor.PROFILE,read_sensor.PROFILE,mapping_sensor.PROFILE,startup_sensor.PROFILE,joint_sensor.PROFILE,generation_sensor.PROFILE,endpoint_sensor.PROFILE} else profiler_sensor.MAX_BYTES if prepared.get("profile") in {profiler_sensor.PROFILE,release_observation.PROFILER_PROFILE} else init_sensor.MAX_BYTES if prepared.get("profile") in {init_sensor.PROFILE,init_release.PROFILE} else rank_sensor.MAX_BYTES if prepared.get("profile") in {rank_sensor.PROFILE,release_observation.RANK_PROFILE} else stream_sensor.MAX_BYTES if prepared.get("profile") in {stream_sensor.PROFILE,release_observation.STREAM_PROFILE,*release_catalog.STREAM_PROFILES} else attempt.MAX_BYTES if prepared.get("profile") in {attempt.PROFILE,output_sensor.PROFILE} else online.MAX_BYTES if self.file_read_profile is not None else 262144
        if is_approved_read:
            self.file_read_profile, self.file_read_limit = EXTENDED_RECORDING_PROFILE, read_sensor.MAX_BYTES
        self.binary=binary;self.deadline=time.monotonic()+duration
        self.runner=runner or capture_pipes;self.injected=runner is not None
        self.programs={"file":_FILE_READER,"context":CONTEXT_READER,"inventory":INVENTORY_READER,"inventory_rolling":ROLLING_INVENTORY_READER,"seal":LARGE_SESSION_SEALER if prepared.get("profile") in _SGLANG_PROFILES else SESSION_SEALER}
        self.wrapped={key:supervised_source(value) for key,value in self.programs.items()}
        self.rows=[];self.gap=False;self._parent_cleanup_failures=0

    def _remaining(self,deadline):
        value=min(self.deadline,deadline)-time.monotonic()
        if value <= 0:
            raise KubernetesCaptureError(failure_kind=KubernetesCaptureFailureKind.BUDGET)
        return value

    def _request(self,args,*,deadline,cap):
        remaining=self._remaining(deadline)
        argv=[self.binary,f"--context={self.binding['context']}",f"--request-timeout={remaining:.3f}s",*args]
        try:
            result=self.runner(argv,timeout=remaining,env_extra={},max_stdout_bytes=cap,max_stderr_bytes=4096)
        except Exception:
            self.gap=True
            raise KubernetesCaptureError(failure_kind=KubernetesCaptureFailureKind.RUNNER) from None
        try:
            pipe=result["capture"];raw=result["stdout_bytes"]
            parent_cleanup = pipe.get("pipes_closed") is False or "child_reap" in pipe.get("read_errors",[])
            if parent_cleanup:
                self.gap=True
                self._parent_cleanup_failures+=1
            returncode = result["returncode"]
            if (returncode!=0 or pipe.get("complete") is not True
                    or pipe.get("bounded_at_source") is not True or pipe.get("timed_out") is not False
                    or pipe.get("truncated") is not False or type(raw) is not bytes or len(raw)>cap):
                failure_kind = _pipe_failure_kind(returncode, pipe, raw, cap, parent_cleanup)
            else:
                return raw
        except Exception:
            failure_kind = KubernetesCaptureFailureKind.MALFORMED_CAPTURE
        self.gap=True
        raise KubernetesCaptureError(failure_kind=failure_kind) from None

    def snapshot(self,timeout=5):
        """Transient verified identity/mount projection; never a raw API object."""
        deadline=time.monotonic()+timeout;expected=self.binding["engine"]
        try:
            namespace=strict_json(self._request(["get","namespace",expected["namespace"],"-o","json"],
                deadline=deadline,cap=262144),limit=262144)
            if (namespace.get("kind")!="Namespace" or namespace["metadata"].get("name")!=expected["namespace"]):
                raise KubernetesCaptureError()
            pod=strict_json(self._request([f"--namespace={expected['namespace']}","get","pod",expected["pod"],"-o","json"],
                deadline=deadline,cap=262144),limit=262144)
            if pod.get("kind")!="Pod":raise KubernetesCaptureError()
            return project_owned_snapshot(pod,namespace,expected,self.binding["run_id"],require_ready=False)
        except Exception:
            self.gap=True
            raise KubernetesCaptureError() from None

    def _owner(self,timeout):
        value=self.snapshot(timeout)
        return verify_owned_pod(value["pod"],value["namespace"]["metadata"],self.binding["engine"],self.binding["run_id"],require_ready=False)

    def _selected(self,client,target,container,image):
        expected=self.binding["engine"]
        if (client is not self or sha256_hex(canonical_json(target))!=self.target_sha256
                or container!=expected["container"] or image!=expected["image"]):
            raise KubernetesCaptureError()

    def owner_identity(self,client,target,container,image,timeout):
        self._selected(client,target,container,image)
        return self._owner(timeout)

    def _program(self,container,argv,max_bytes):
        if (container!=self.binding["engine"]["container"] or type(argv) is not list
                or len(argv) not in (4,5) or any(type(v) is not str for v in argv)
                or argv[:2]!=["python3","-c"] or type(max_bytes) is not int):
            raise KubernetesCaptureError()
        if argv[2]==_FILE_READER and len(argv)==5:
            if not re.fullmatch(r"[1-9][0-9]{4,6}",argv[4]):
                raise KubernetesCaptureError()
            budget=int(argv[4])
            if not MAX_BYTES<=budget<=self.file_read_limit or str(budget)!=argv[4] or max_bytes!=2*budget:
                raise KubernetesCaptureError()
            prefix=re.escape("/guard-lifecycle/data/"+self.session+"/")
            if re.fullmatch(prefix+r"pid-[1-9][0-9]{0,9}-[1-9][0-9]{0,19}(?:-segment-[0-9]{1,10})?\.jsonl",argv[3]) is None:
                raise KubernetesCaptureError()
            return "file"
        if argv[2]==CONTEXT_READER and len(argv)==4 and max_bytes==4096 and re.fullmatch(r"[1-9][0-9]{0,9}",argv[3]):
            return "context"
        if argv[2]==INVENTORY_READER and len(argv)==4 and max_bytes==65536 and argv[3]==self.session:
            return "inventory"
        if argv[2]==ROLLING_INVENTORY_READER and len(argv)==4 and max_bytes==131072 and argv[3]==self.session:
            return "inventory_rolling"
        # Sealing writes the session control file: a state change, refused on a stock target (D3).
        if (argv[2]==self.programs["seal"] and not self.read_only and getattr(self,"overlay_qualification",None) is None
                and len(argv)==5 and max_bytes==4096 and argv[3]==self.session
                and argv[4]==str(self.file_read_limit)):
            return "seal"
        raise KubernetesCaptureError()

    def exec_bounded(self,container,argv,*,timeout,max_bytes):
        key=self._program(container,argv,max_bytes)
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=5:
            raise KubernetesCaptureError()
        deadline=min(self.deadline,time.monotonic()+timeout)
        before=self._owner(self._remaining(deadline))
        role=self.binding["engine"]
        row={"program":key,"owner_before_after_verified":False,"transport_complete":False,
             "diagnostic_codes":[],**({"pid":int(argv[3]),"result":"unavailable"} if key=="context" else {})}
        try:
            budget=self._remaining(deadline)
            raw=self._request([f"--namespace={role['namespace']}","exec",role["pod"],f"--container={role['container']}",
                "--","python3","-I","-S","-B","-c",self.wrapped[key],repr(budget),*argv[3:]],
                deadline=deadline,cap=max_bytes)
            try:
                text=raw.decode("utf-8","strict")
            except UnicodeDecodeError:
                raise KubernetesCaptureError(failure_kind=KubernetesCaptureFailureKind.UTF8_DECODE) from None
            row["transport_complete"]=True
            if key=="context":
                try:schema=strict_json(raw,limit=4096).get("schema")
                except Exception:schema=None
                row["result"]={"guard-lifecycle-process-context/1":"context","guard-lifecycle-process-absent/1":"process_absent"}.get(schema,"unrecognized")
        except Exception as error:
            row["diagnostic_codes"].append("KUBERNETES_READ_TRANSPORT_UNAVAILABLE")
            self.gap=True
            self.rows.append(row)
            failure_kind = KubernetesCaptureFailureKind.UNAVAILABLE
            if type(error) is KubernetesCaptureError and type(error.failure_kind) is KubernetesCaptureFailureKind:
                failure_kind = error.failure_kind
            raise KubernetesCaptureError(failure_kind=failure_kind) from None
        try:row["owner_before_after_verified"]=self._owner(self._remaining(deadline))==before
        except Exception:row["diagnostic_codes"].append("KUBERNETES_READ_OWNER_RECHECK_UNAVAILABLE")
        if not row["owner_before_after_verified"]:self.gap=True
        self.rows.append(row)
        return SimpleNamespace(returncode=0,stdout=text,stderr="",owner_before=before,
            owner_binding_verified=row["owner_before_after_verified"],
            capture={"complete":True,"bounded_at_source":True,"timed_out":False,"truncated":False,
                     "owner_binding_verified":row["owner_before_after_verified"]})

    def mark_collection_gap(self,pid,code):
        """A caller finding the read could not show: a recorded process vanished without its exit record."""
        self.gap=True
        row=next((r for r in reversed(self.rows) if r.get("program")=="context" and r.get("pid")==pid),None)
        if row is None:raise KubernetesCaptureError()
        row["diagnostic_codes"].append(code)

    def read_file(self,client,target,*,container,image,path,timeout=5,max_bytes=MAX_BYTES):
        self._selected(client,target,container,image)
        validate_owned_source(container=container,image=image,path=path)
        if type(max_bytes) is not int or not MAX_BYTES<=max_bytes<=self.file_read_limit:raise KubernetesCaptureError()
        result=self.exec_bounded(container,["python3","-c",_FILE_READER,path,str(max_bytes)],timeout=timeout,max_bytes=2*max_bytes)
        raw,file_identity=validate_file_result(result,max_bytes=max_bytes,read_profile=self.file_read_profile)
        role=self.binding["engine"]
        return raw,{"capture_sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw),"owner":result.owner_before,
            "file_identity":file_identity,"producer_authenticated":False,"record_authenticity_verified":False,
            "owner_binding_verified":result.owner_binding_verified,
            "native_image_reference":{"declared_image":role["image"],"reported_image_id":role["image_id"],
                "api_binding_verified_before":True,"api_binding_verified_after":result.owner_binding_verified,
                "node_runtime_image_verified":False,
                "manifest_ancestry_verified":False,"transport":PROFILE}}

    def seal_session(self):
        """Signal exactly this session and verify stable terminal recording tails.

        Full parser/source/process coverage remains capture_session's boundary.
        This never stops the serving process, another session, or a GPU worker.
        """
        cleanup_before=self._parent_cleanup_failures
        try:
            result=self.exec_bounded(self.binding["engine"]["container"],
                ["python3","-c",self.programs["seal"],self.session,str(self.file_read_limit)],timeout=5,max_bytes=4096)
            value=strict_json(result.stdout.encode(),limit=4096)
            if (type(value) is not dict or set(value)!={"schema","session","sealed","recordings_closed","terminal_inventory_sha256"}
                    or value["schema"]!="guard-session-seal/1" or value["session"]!=self.session
                    or value["sealed"] is not True or type(value["recordings_closed"]) is not int
                    or not 1<=value["recordings_closed"]<=32
                    or type(value["terminal_inventory_sha256"]) is not str
                    or re.fullmatch(r"[0-9a-f]{64}",value["terminal_inventory_sha256"]) is None
                    or result.owner_binding_verified is not True or self._parent_cleanup_failures!=cleanup_before):
                raise KubernetesCaptureError()
            return {"sealed":True}
        except Exception:
            self.gap=True
            return {"sealed":False}

    def image_check(self,provenance,source):
        if getattr(self,'node_image_verification',None) is None:return False
        from .node_image_proof import collect_local_node_image_proof,validate_node,kernel_identity,failure_code
        try:
            engine=self.binding['engine']
            if source.get('container')!=engine['container']or source.get('image')!=engine['image']:raise ValueError
            owner=self._owner(5)
            if provenance.get('owner')!=owner:raise ValueError
            def node():
                return strict_json(self._request(['get','node',engine['node'],'-o','json'],deadline=time.monotonic()+5,cap=262144),limit=262144)
            before=node();proof=collect_local_node_image_proof({**self.binding,"lab":getattr(self,"lab",False)},before,runner=self.runner if self.injected else None,timeout=min(30,self._remaining(self.deadline)))
            receipt=proof.public_receipt()
            if not proof.matches(engine)or validate_node(node(),engine['node'],kernel_identity())!=receipt['node']or self._owner(5)!=owner:raise ValueError
            if len(self.node_image_receipts)>=64:raise ValueError
            self.node_image_receipts.append(receipt)
            if type(provenance.get('native_image_reference'))is dict:
                provenance['native_image_reference'].update(node_runtime_image_verified=True,manifest_ancestry_verified=True,node_image_proof_sha256=sha256_hex(canonical_json(receipt)))
            return True
        except Exception as error:
            codes=getattr(self,'node_image_failure_codes',set());codes.add(failure_code(error));self.node_image_failure_codes=codes
            self.node_image_proof_failures=getattr(self,'node_image_proof_failures',0)+1;self.gap=True;return False

    def report(self):
        return {"profile":PROFILE,"target_binding_sha256":sha256_hex(canonical_json(self.binding)),
            "context_sha256":hashlib.sha256(self.binding["context"].encode()).hexdigest(),
            "programs":{k:{"source_sha256":hashlib.sha256(v.encode()).hexdigest(),
                "supervisor_sha256":hashlib.sha256(self.wrapped[k].encode()).hexdigest()} for k,v in self.programs.items()},
            "reads":self.rows,"collection_gap":self.gap,"node_image_failure_codes":sorted(getattr(self,"node_image_failure_codes",set())),"node_runtime_image_verified":bool(getattr(self,"node_image_receipts",[])and not getattr(self,"node_image_proof_failures",0)),
            **({"node_image_proofs":self.node_image_receipts}if getattr(self,"node_image_receipts",[])else{}),
            **({"parent_cleanup_unverified":True} if self._parent_cleanup_failures else {}),
            **({"target_class":"stock_sensor_overlay",
                "overlay_qualification_sha256":sha256_hex(canonical_json(self.overlay_qualification))}
               if getattr(self,"overlay_qualification",None) is not None else {}),
            "producer_authenticated":False,"engine_started":False,"injected_runner":self.injected}
