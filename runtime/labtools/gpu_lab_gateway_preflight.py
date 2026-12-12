"""Offline host checks required BEFORE applying/restarting the GPU Lab Gateway.

Reads only; never creates a directory, a revocation list or an approval. Paths
must be the hostPath values in the final Gateway manifest on its target node.
This checks local prerequisites, not agreement with the live engine or a Pod's
UID permissions. It neither contacts Kubernetes/AWS nor applies manifests.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import stat

from serving_runtime.policy.policy_state import load_revocations


# Gateway/engine split (deploy/gpu-lab-split): the directories the Gateway and its
# record volume use on the control node. There is no model folder and no
# management-access folder here; both only exist on the engine node. A test renders
# the overlay and compares this list with it.
SPLIT_HOST_PATHS = (
    ("bundles", "/srv/serving/bundles"),
    ("verification_approved", "/srv/serving/verification/approved"),
    ("observation", "/srv/serving/observation"),
    ("journal", "/srv/serving/runtime/data"),
)
CONTROL_LABEL = "byul.io/role"
CONTROL_VALUE = "control"
MAX_NODES_JSON = 4 * 1024 * 1024


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    reason_code: str


def _plain_path(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("INVALID_PATH")
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("SYMLINK_PATH")
    return path


def _directory(path, name, prefix):
    try:
        path = _plain_path(path)
        info = path.stat()
        if not stat.S_ISDIR(info.st_mode):
            return Check(name, False, prefix + "_NOT_DIRECTORY")
        return Check(name, True, prefix + "_OK")
    except FileNotFoundError:
        return Check(name, False, prefix + "_NOT_FOUND")
    except NotADirectoryError:
        return Check(name, False, prefix + "_NOT_DIRECTORY")
    except ValueError:
        return Check(name, False, prefix + "_INVALID_PATH")
    except OSError:
        return Check(name, False, prefix + "_READ_ERROR")


def _revocations(approved_dir, approved):
    if not approved.ok:
        return Check("revocations", False, "REVOCATIONS_CHECK_BLOCKED")
    try:
        path = _plain_path(Path(approved_dir) / "revocations.json")
        info = path.stat()
        # Reject special files before the existing loader can attempt to read them.
        if not stat.S_ISREG(info.st_mode):
            return Check("revocations", False, "REVOCATIONS_NOT_REGULAR_FILE")
        state = load_revocations(path)  # Gateway's exact strict JSON/schema validation
        return Check("revocations", state.state == "ok", state.error_code or "REVOCATIONS_OK")
    except FileNotFoundError:
        return Check("revocations", False, "REVOCATIONS_NOT_FOUND")
    except ValueError:
        return Check("revocations", False, "REVOCATIONS_INVALID_PATH")
    except OSError:
        return Check("revocations", False, "REVOCATIONS_READ_ERROR")


def collect(approved_dir, model_root):
    approved = _directory(approved_dir, "verification_directory", "VERIFICATION_DIRECTORY")
    model = _directory(model_root, "model_directory", "MODEL_DIRECTORY")
    return [approved, model, _revocations(approved_dir, approved)]


def _has_gpu(item):
    status = item.get("status") if isinstance(item.get("status"), dict) else {}
    for key in ("allocatable", "capacity"):
        values = status.get(key) if isinstance(status.get(key), dict) else {}
        try:
            if int(str(values.get("nvidia.com/gpu", "0"))) > 0:
                return True
        except ValueError:
            return True  # Unreadable GPU count: do not call the node GPU-free.
    labels = (item.get("metadata") or {}).get("labels")
    return isinstance(labels, dict) and labels.get("nvidia.com/gpu.present") == "true"


def _control_node(nodes_json):
    """Read `kubectl get nodes -o json` output the operator saved; never contacts Kubernetes."""
    name = "control_node"
    if nodes_json is None:
        return Check(name, False, "NODE_LABELS_NOT_PROVIDED")
    try:
        path = _plain_path(nodes_json)
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_NODES_JSON:
            return Check(name, False, "NODES_JSON_INVALID")
        document = json.loads(path.read_bytes().decode("utf-8"))
    except FileNotFoundError:
        return Check(name, False, "NODES_JSON_NOT_FOUND")
    except (ValueError, RecursionError):  # includes bad paths and JSON/UTF-8 errors
        return Check(name, False, "NODES_JSON_INVALID")
    except OSError:
        return Check(name, False, "NODES_JSON_READ_ERROR")
    items = document.get("items") if isinstance(document, dict) else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        return Check(name, False, "NODES_JSON_INVALID")
    labeled = []
    for item in items:
        labels = (item.get("metadata") or {}).get("labels")
        if isinstance(labels, dict) and labels.get(CONTROL_LABEL) == CONTROL_VALUE:
            labeled.append(item)
    if not labeled:
        return Check(name, False, "CONTROL_NODE_MISSING")
    if len(labeled) > 1:
        return Check(name, False, "CONTROL_NODE_MULTIPLE")
    node = labeled[0]
    taints = (node.get("spec") or {}).get("taints")
    tainted = isinstance(taints, list) and any(
        isinstance(t, dict)
        and t.get("key") == CONTROL_LABEL
        and t.get("value") == CONTROL_VALUE
        and t.get("effect") == "NoSchedule"
        for t in taints
    )
    if not tainted:
        return Check(name, False, "CONTROL_NODE_NOT_TAINTED")
    if _has_gpu(node):
        return Check(name, False, "CONTROL_NODE_HAS_GPU")
    return Check(name, True, "CONTROL_NODE_OK")


def collect_split(approved_dir, host_paths, nodes_json=None):
    """Prerequisites of the control node that will run the Gateway (run it on that node)."""
    approved = _directory(approved_dir, "verification_directory", "VERIFICATION_DIRECTORY")
    checks = [approved, _revocations(approved_dir, approved)]
    for name, path in host_paths:
        checks.append(_directory(path, "host_path_" + name, "HOST_PATH_" + name.upper()))
    checks.append(_control_node(nodes_json))
    return checks


class _Parser(argparse.ArgumentParser):
    """Rejects argument combinations that argparse cannot express on its own."""

    def parse_args(self, args=None, namespace=None):
        parsed = super().parse_args(args, namespace)
        if parsed.split and parsed.model_root is not None:
            self.error("--split takes no --model-root: the model folder stays on the engine node")
        if not parsed.split and parsed.model_root is None:
            self.error("--model-root is required (or use --split)")
        if not parsed.split and parsed.nodes_json is not None:
            self.error("--nodes-json is only used with --split")
        return parsed


ARGUMENTS = (
    ("--approved-dir", {"default": "/srv/serving/verification/approved"}),
    (
        "--model-root",
        {"help": "exact model hostPath in the final Gateway manifest; confirm live engine separately"},
    ),
    (
        "--split",
        {
            "action": "store_true",
            "help": "control node of the Gateway/engine split: checks the split host paths and takes no --model-root",
        },
    ),
    (
        "--nodes-json",
        {
            "metavar": "PATH",
            "help": "saved `kubectl get nodes -o json`; with --split, checks the control node label, taint and no GPU",
        },
    ),
)


def build_parser():
    parser = _Parser(description=__doc__)
    for flag, options in ARGUMENTS:
        parser.add_argument(flag, **options)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.split:
        checks = collect_split(args.approved_dir, SPLIT_HOST_PATHS, nodes_json=args.nodes_json)
    else:
        checks = collect(args.approved_dir, args.model_root)
    for check in checks:
        # Fixed labels/codes only. Never echo input paths, JSON or error text.
        print(f"{check.name}: {'ok' if check.ok else 'fail'} [{check.reason_code}]")
    if not all(check.ok for check in checks):
        print("GATEWAY_PREFLIGHT_FAILED: 적용/재시작을 중단하고 승인본·경로를 확인하세요.")
        return 1
    if args.split:
        print("GATEWAY_SPLIT_PREFLIGHT_PASSED: 통제 노드 경로·폐기 목록·노드 라벨 확인. Pod 읽기 권한·엔진 노드는 별도 확인.")
        return 0
    print("GATEWAY_PREFLIGHT_PASSED: 로컬 경로·폐기 목록 형식 확인. 실엔진 경로 일치·Pod 읽기 권한은 별도 확인.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
