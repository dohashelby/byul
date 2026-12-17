"""Local entry point using the same verified-current boundary and sync engine."""

import json
import os
import sys
from pathlib import Path

from ..operations.agent import Agent, Config, ID, Rejected, locked
from ..common.kube_context import sensor_namespace
from .sync import SyncFailure, TETRAGON_LOAD_MAX_SECONDS, sync


def main(args):
    report = {"state": "failed", "code": "VALIDATION_FAILED", "dry_run": not args.execute}
    try:
        load_timeout = int(os.environ.get("BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS", TETRAGON_LOAD_MAX_SECONDS))
        if not 1 <= load_timeout <= TETRAGON_LOAD_MAX_SECONDS:
            raise ValueError("invalid Tetragon load timeout")
        agent = Agent(
            None,
            Config(
                "local",
                args.bundle_root,
                args.context,
                args.namespace,
                sensor_namespace=sensor_namespace(getattr(args, "sensor_namespace", None)),
                kubeconfig=args.kubeconfig,
                token_env_file=args.token_env_file,
                status_url=args.status_url,
                execute=args.execute,
            ),
        )
        if args.existing and not ID.fullmatch(args.existing):
            raise ValueError()
        with locked(args.lock_file):
            current, intent = agent.current()
            source = Path(args.bundle_dir) if args.bundle_dir else Path(args.bundle_root) / args.existing
            bundle = agent.verified_bundle(source)
            agent.check_target(bundle)

            def guard():
                observed, _ = agent.current()
                live = agent.verified_bundle(Path(args.bundle_root) / observed["bundle_id"])
                if observed["bundle_id"] != bundle.bundle_id or live.sha256 != bundle.sha256:
                    raise SyncFailure("STATE_CHANGED")

            guard()

            def verify(inference):
                agent.sync_gateway(inference)
                guard()

            report = sync(
                intent,
                context=args.context,
                namespace=args.namespace,
                run=agent.run,
                read_mode=agent.sync_mode,
                read_daemons=agent.sync_modes,
                include_daemon_evidence=True,
                tetragon_load_timeout=load_timeout,
                verify_gateway=verify,
                components=args.components,
                cilium_apply=args.cilium_apply,
                execute=args.execute,
                before_apply=guard,
            )
    except SyncFailure as error:
        report["code"] = error.code
    except Rejected as error:
        report["code"] = str(error)
    except Exception:
        pass
    if report.get("code") == "SAFETY_REJECTED" and any(
        step["stage"] == "dry-run" and step["state"] == "failed" for step in report.get("steps", [])
    ):
        print(
            "기존 Tetragon 정책의 live 모드와 안전한 원복 조건을 확인하세요. "
            "GPU 노드가 중지된 유지보수 창에서는 enforce render로 후보만 만들고, "
            "대상 노드와 Tetragon이 Ready인 상태에서 sync dry-run을 다시 실행하세요.",
            file=sys.stderr,
        )
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report["state"] in {"checked", "succeeded"} else 1
