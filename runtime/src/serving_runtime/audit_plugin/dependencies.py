"""Record the registration inventory and confirm successful runtime imports."""

from datetime import datetime, timezone
import json
import os
import sys
import threading

from serving_runtime.common import engine_dependencies as deps


class DependencyMonitor:
    def __init__(self, inventory, *, role, approved_modules=None, pod_uid=None):
        self.inventory = deps.canonical_inventory(inventory)
        self.sha256 = deps.inventory_sha256(self.inventory)
        self.role = role
        self.pod_uid = pod_uid
        self.registered_at = datetime.now(timezone.utc).isoformat()
        self._startup_modules = frozenset(self.inventory["loaded_modules"])
        self._approved = self._startup_modules if approved_modules is None else frozenset(approved_modules)
        self._reference = "registration" if approved_modules is None else "approved"
        self._pending = set()
        self._loaded = set()
        self._unwritten = set()
        self._truncated = False
        self._lock = threading.Lock()

    def registration_record(self):
        return {
            "schema_version": deps.INVENTORY_SCHEMA,
            "record_kind": "dependency_inventory",
            "wall": self.registered_at,
            "pid": os.getpid(),
            "pod_uid": self.pod_uid,
            "role": self.role,
            "sha256": self.sha256,
            "inventory": self.inventory,
        }

    def track(self, name):
        root = deps.module_root(name)
        if root is None or root in self._startup_modules:
            return
        with self._lock:
            if root in self._loaded or root in self._pending:
                return
            if len(self._loaded) + len(self._pending) >= deps.MODULE_LIMIT:
                self._truncated = True
                return
            self._pending.add(root)

    def snapshot(self, write):
        with self._lock:
            loaded = {root for root in self._pending if _loaded(root)}
            self._pending.difference_update(loaded)
            self._loaded.update(loaded)
            self._unwritten.update(loaded - self._approved)
            unwritten = sorted(self._unwritten)
            snapshot = {
                "inventory": self.inventory, "sha256": self.sha256, "role": self.role,
                "registered_at": self.registered_at, "runtime_modules": sorted(self._loaded),
                "imports_truncated": self._truncated,
            }
        for root in unwritten:
            try:
                written = write({
                    "schema_version": deps.IMPORT_SCHEMA, "record_kind": "dependency_import",
                    "wall": datetime.now(timezone.utc).isoformat(), "pid": os.getpid(),
                    "pod_uid": self.pod_uid, "role": self.role, "module": root, "reference": self._reference,
                })
            except (OSError, RuntimeError):
                break
            if written is not False:
                with self._lock:
                    self._unwritten.discard(root)
        return snapshot


def _loaded(root):
    module = sys.modules.get(root)
    return module is not None and not getattr(getattr(module, "__spec__", None), "_initializing", False)


def start_dependency_monitor(writer, env, *, role):
    from serving_runtime.common import engine_dependencies

    try:
        allowed = env.get("BYUL_AUDIT_APPROVED_MODULES")
        modules = None if allowed is None else engine_dependencies.normalize_modules(json.loads(allowed))
        monitor = DependencyMonitor(
            engine_dependencies.capture_inventory(), role=role, approved_modules=modules, pod_uid=writer.pod_uid,
        )
        if writer.write_event(monitor.registration_record()):
            writer.dependency_monitor = monitor
    except (OSError, RuntimeError, ValueError, TypeError):
        # A dependency observation must not prevent the engine from serving.
        return
