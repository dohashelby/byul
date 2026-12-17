"""Run one approved Seoul pair with an explicit protected manifest and worker bridge."""
import argparse
import base64
import json
import os
from pathlib import Path
import stat
import sys

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import Ref, canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes, strict_json
from guard.store import Store
from guard_sglang.req03_campaign import _selection as select_role
from guard_sglang.req03_owned_startup import held_startup
from guard_sglang.req03_private_probe import prepare_private_probe
from guard_sglang.req03_seoul_owner import Req03SeoulOwner, run_req03_seoul
from guard_sglang.stored_seoul_owner import (
    StoredSeoulOwner, StoredSubject, _load_side, _selection as select_store,
    run_req06_seoul,
)
from guard_sglang.stored_trial import _journal_root


def protected_file(path, expected, *, limit):
    path = Path(path).absolute()
    if os.name != "posix" or any(entry.is_symlink() for entry in (path, *path.parents)):
        raise ValueError("SGLANG_SEOUL_PROTECTED_FILE_REQUIRED")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("SGLANG_SEOUL_PROTECTED_FILE_REQUIRED")
    value = dependency(path, expected)
    if len(value) > limit:
        raise ValueError("SGLANG_SEOUL_INPUT_SIZE")
    return value


def _load_inputs(args, root):
    config = strict_json(protected_file(args.input, args.sha256, limit=2*1024*1024), limit=2*1024*1024)
    fields = {"schema", "check", "context", "namespace_uid", "attempt_id", "plan_ref", "sides"}
    if (type(config) is not dict or set(config) != fields or config["schema"] != "guard-sglang-seoul-site-input/1"
            or config["check"] != args.check or set(config["sides"]) != {"candidate", "baseline"}):
        raise ValueError("SGLANG_SEOUL_INPUT_SCOPE_CHANGED")
    store = Store.read_only(args.store)
    ref = Ref.model_validate(config["plan_ref"])
    resolved = (select_role if args.check == "REQ-03" else select_store)(store, ref)
    if resolved[0].inputs.execution_recipe_sha256 is None:
        raise ValueError("SGLANG_SEOUL_PLAN_NOT_SEALED")
    envs = resolved[4 if args.check == "REQ-03" else 3]
    sides, seeds, site = {}, {}, {}
    for side, env in zip(("baseline", "candidate"), envs, strict=True):
        spec = config["sides"][side]
        seeds[side], site[side] = spec["seed"], spec["site"]
        item = dict(spec["trial"])
        if seeds[side]["environment_ref"] != env.ref().model_dump(mode="json"):
            raise ValueError("SGLANG_SEOUL_INPUT_SCOPE_CHANGED")
        for name, reference in spec["approved_documents"].items():
            loaded = dependency(reference["path"], reference["sha256"])
            item[name] = {"raw": loaded, "sha256": reference["sha256"]}
        if args.check == "REQ-03":
            documents = {key: item.pop(key) for key in ("engine", "gateway", "route", "probe", "gateway_policies")}
            item["private_deployment_inputs"] = documents
            item["capture_directory"] = str(root / (side + "-target"))
            holds = {role: held_startup(role, item[role + "_arguments"]) for role in ("engine", "gateway")}
            prepare_private_probe(store, ref, side, inputs=documents, holds=holds)
            approved_names = {*item["role_inputs"]["roles"].values(), item["role_inputs"]["wrong_key_env"]}
            approved_values = item["environ"]
            if (set(approved_values) != approved_names or len(approved_names) != 3
                    or not all(type(value) is str and value for value in approved_values.values())
                    or len(set(approved_values.values())) != 3):
                raise ValueError("SGLANG_REQ03_PROTECTED_ROLE_CREDENTIALS_REQUIRED")
        else:
            for actor in ("owner", "other"):
                item[actor] = StoredSubject(**item[actor])
            item["journal_root"] = str(root)
            _load_side(side, item, env)
        sides[side] = item
    return config, ref, sides, seeds, site


def _stager(args):
    # The owner configures an existing worker bridge. The bridge receives only
    # public observer assets or their manifest pins, without inference secrets.
    path = Path(args.worker_bridge).absolute()
    protected_file(path, args.worker_bridge_sha256, limit=65536)
    def invoke(**request):
        request["check"] = args.check
        if "raw" in request:
            request["raw_b64"] = base64.b64encode(request.pop("raw")).decode("ascii")
        result = capture_pipes([sys.executable, str(path)], timeout=120, env_extra={},
                               max_stdout_bytes=65536, max_stderr_bytes=4096,
                               input_bytes=canonical_json(request))
        if result["returncode"] != 0 or not result["capture"]["complete"]:
            raise ValueError("SGLANG_SEOUL_WORKER_BRIDGE_FAILED")
        return strict_json(result["stdout_bytes"], limit=65536)
    return invoke


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", choices=("REQ-03", "REQ-06"), required=True)
    parser.add_argument("--store", required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--evidence-root", required=True)
    parser.add_argument("--worker-bridge")
    parser.add_argument("--worker-bridge-sha256")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    root = _journal_root(args.evidence_root)
    config, ref, sides, seeds, site = _load_inputs(args, root)
    if not args.execute:
        print(json.dumps({"check": args.check, "plan": ref.model_dump(mode="json"),
                          "local_validation": True, "cluster_called": False}))
        return
    if not args.worker_bridge or not args.worker_bridge_sha256:
        raise ValueError("SGLANG_SEOUL_WORKER_BRIDGE_REQUIRED")
    # Refuse reusing an attempt's private evidence directory.
    reservation = root / "seoul-site-run-reservation.json"
    with os.fdopen(os.open(reservation, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(canonical_json({"check": args.check, "attempt_id": config["attempt_id"], "input_sha256": args.sha256}))
        stream.flush(); os.fsync(stream.fileno())

    def preserve(*, side, kind, raw):
        if side not in ("candidate", "baseline") or not kind.replace("-", "").isalnum():
            raise ValueError("SGLANG_SEOUL_ORIGINAL_NAME_INVALID")
        with os.fdopen(os.open(root / (side + "-" + kind + ".bin"),
                              os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600), "wb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        return sha256_hex(raw)

    options = dict(context=config["context"], namespace_uid=config["namespace_uid"],
                   seeds=seeds, stage_node=_stager(args), preserve=preserve)
    if args.check == "REQ-03":
        owner = Req03SeoulOwner(site=site, **options)
        run = run_req03_seoul
    else:
        owner = StoredSeoulOwner(**options)
        run = run_req06_seoul
    result = run(args.store, ref, attempt_id=config["attempt_id"], side_inputs=sides, owner=owner)
    preserve(side="candidate", kind="guard-report-reference", raw=canonical_json(result))
    print(json.dumps({"check": args.check, "attempt_id": config["attempt_id"], "saved": True}, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as error:
        # User-controlled callbacks and API errors can include protected input.
        code = str(error).partition(":")[0]
        if not code.startswith("SGLANG_") or not code.isascii() or not code.replace("_", "").isalnum():
            code = "SGLANG_SEOUL_EXECUTION_FAILED"
        print(code, file=sys.stderr)
        sys.exit(1)
