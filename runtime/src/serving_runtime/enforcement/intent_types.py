"""Enforcement intent schema and typed policy values."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from serving_runtime.common.enforce_rules import IntentError


SCHEMA = "runtime-enforcement-intent/1.0"
SCHEMA_V11 = "runtime-enforcement-intent/1.1"
DEFAULT_KUBE_API_PORT = 6443
SCHEMAS = frozenset({SCHEMA, SCHEMA_V11})

TETRAGON_RULE_MODES = frozenset({"TG-SECRET-01", "TG-EXEC-01", "TG-ASSET-01", "TG-ASSET-02", "TG-CACHE-01"})
PHASES = ("loading", "compiling", "inferring")


@dataclass(frozen=True)
class Workload:
    labels: dict[str, str]
    port: int | None = None
    management_port: int | None = None
    container_name: str | None = None


@dataclass(frozen=True)
class EndpointRef:
    labels: dict[str, str]
    port: int
    protocol: str


@dataclass(frozen=True)
class DNSIntent:
    namespace: str
    labels: dict[str, str]
    port: int


@dataclass(frozen=True)
class EgressAllow:
    fqdn: str | None
    cidr: str | None
    port: int
    protocol: str
    endpoint: dict[str, str] | None = None


@dataclass(frozen=True)
class AcquireIntent:
    """SP4: the model acquisition Job/Pod, separate from the serving engine."""

    labels: dict[str, str]
    egress_allow: tuple[EgressAllow, ...]


@dataclass(frozen=True)
class TestReceiver:
    """A team-owned fixture that allowed and denied tasks both try to reach."""

    name: str
    labels: dict[str, str]
    port: int
    protocol: str
    allowed_from: tuple[str, ...]


@dataclass(frozen=True)
class CacheGeneration:
    engine: str
    image_id: str
    model_revision: str
    compile_profile: str

    def path(self, cache_root: str) -> str:
        return str(Path(cache_root) / self.engine / self.image_id / self.model_revision / self.compile_profile)


@dataclass(frozen=True)
class AssetsIntent:
    """SP1: supply paths, accounts, and the cache generation for one engine."""

    tokenizer_dir: str | None
    manifest_path: str
    cache_root: str
    cache_generation: CacheGeneration
    engine_uid: int
    acquire_uid: int | None
    probe_uid: int | None
    # Where the engine container sees its current generation when it is
    # mounted alone (for example the AWS lab mounts it at /cache). cache_root
    # and the generation path then describe the host directory tree.
    cache_mount_path: str | None = None

    @property
    def generation_path(self) -> str:
        return self.cache_generation.path(self.cache_root)

    @property
    def engine_cache_path(self) -> str:
        """The current generation as the engine process sees it."""

        return self.cache_mount_path or self.generation_path

    @property
    def engine_cache_watch_root(self) -> str:
        """Prefix for engine-side cache events (Tetragon, exec-from-cache)."""

        return self.cache_mount_path or self.cache_root


@dataclass(frozen=True)
class ProtectedPaths:
    model_dir: str
    cache_dir: str
    secret_paths: tuple[str, ...]
    enforce_exact_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class EnforcementIntent:
    namespace: str
    gateway: Workload
    engine: Workload
    metrics_collectors: tuple[Workload, ...]
    dns: DNSIntent
    engine_egress_allow: tuple[EgressAllow, ...]
    protected_paths: ProtectedPaths
    allowed_engine_binaries: tuple[str, ...]
    tetragon_mode: str
    probe_path: str | None
    schema: str = SCHEMA
    acquire: AcquireIntent | None = None
    test_receivers: tuple[TestReceiver, ...] = ()
    observer_kube_api: bool = False
    # Plan §4.3: only the registered API port. 6443 is the kube-apiserver port
    # in the kind lab; the formal cluster must confirm its actual port.
    observer_kube_api_port: int = DEFAULT_KUBE_API_PORT
    assets: AssetsIntent | None = None
    phase_binaries: tuple[tuple[str, tuple[str, ...]], ...] = ()
    suspect_binaries: tuple[str, ...] = ()
    parent_constraints: tuple[tuple[str, tuple[str, ...]], ...] = ()
    suspect_parent_contexts: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = ()
    tetragon_rule_modes: tuple[tuple[str, str], ...] = ()
    tetragon_allowed_modes: tuple[tuple[str, tuple[str, ...]], ...] = ()
    tetragon_enforce_method: str | None = None
    tetragon_openat_symbol: str | None = None
    tetragon_kernel_identity: bool = False
    # Additional download/code locations, e.g. a custom HF_MODULES_CACHE.
    code_load_watch_paths: tuple[str, ...] = ()

    exec_deny_binaries: tuple[str, ...] = ()
    exec_deny_exempt_callers: tuple[str, ...] = ()
    tetragon_enforce_methods: tuple[tuple[str, str], ...] = ()

    def enforce_method(self, rule_id: str) -> str | None:
        legacy = self.tetragon_enforce_method if rule_id == "TG-SECRET-01" else None
        return dict(self.tetragon_enforce_methods).get(rule_id, legacy)

    def tetragon_rule_mode(self, rule_id: str) -> str:
        return dict(self.tetragon_rule_modes).get(rule_id, "monitor")

    def allowed_modes(self, rule_id: str) -> tuple[str, ...]:
        # Legacy modes express candidate capability, never current server MODE.
        legacy = ("monitor", "enforce") if self.tetragon_rule_mode(rule_id) == "enforce" else ("monitor",)
        return dict(self.tetragon_allowed_modes).get(rule_id, legacy)

    def binaries_for(self, phase: str) -> tuple[str, ...]:
        return dict(self.phase_binaries).get(phase, ())


def intent_object(value: Any, path: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise IntentError(f"{path} must be an object")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise IntentError(f"{path} has unknown fields: {', '.join(unknown)}")
    return value


def required_field(document: dict[str, Any], field: str, path: str) -> Any:
    if field not in document:
        raise IntentError(f"{path}.{field} is required")
    return document[field]


def nonempty_string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise IntentError(f"{path} must be a non-empty string without outer whitespace")
    return value
