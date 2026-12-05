"""Engine-container entry for the selected REQ-08 recorder.

Installed as a private owned_a module. It uses only stdlib and the pinned A
assets, and is invoked by the selected launcher before serving any requests.
"""

import importlib.metadata
import json
import os
from pathlib import Path
import re
import stat
import sys
import types


ROOT = Path("/guard-lifecycle")
SETTINGS = "req08-worker-bootstrap.json"
HTTP_SERVER = "sglang.srt.entrypoints.http_server"


def _directory(path):
    if path != ROOT and ROOT not in path.parents:
        raise ValueError("SGLANG_REQ08_WORKER_DIRECTORY_INVALID")
    if path != ROOT:
        _directory(path.parent)
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("SGLANG_REQ08_WORKER_DIRECTORY_INVALID")


def install(expected_sha256, *, frontend, staged_session=None):
    """Install the existing observer in this engine process with its mounted files."""
    from . import sglang_reuse_a_identity_sensor as identity
    from . import sglang_reuse_a_input_path_sensor as sensor
    from .sglang_reuse_a_case_cohort import CaseInvocationRegistry
    from .sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
    from .sglang_reuse_a_send_wait import canonical_json, sha256_hex

    _directory(ROOT)
    if (type(expected_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
            or type(frontend) is not bool or HTTP_SERVER in sys.modules):
        raise ValueError("SGLANG_REQ08_WORKER_SELECTION_INVALID")
    if staged_session is None:
        settings_path = ROOT / SETTINGS
    else:
        if type(staged_session) is not str or not re.fullmatch(r"[0-9a-f]{32}", staged_session):
            raise ValueError("SGLANG_REQ08_WORKER_SELECTION_INVALID")
        settings_path = ROOT / "data" / ("req08-startup-" + staged_session) / SETTINGS
    raw = identity._dependency(settings_path, expected_sha256)
    settings = json.loads(raw)
    if (canonical_json(settings) != raw or settings.get("schema") != "guard-sglang-req08-worker-bootstrap/1"
            or settings["version"] != importlib.metadata.version("sglang")
            or staged_session is not None and settings["session"] != staged_session):
        raise ValueError("SGLANG_REQ08_WORKER_SETTINGS_INVALID")
    for name, expected in settings["assets"].items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or len(identity._dependency(ROOT / path, expected["sha256"])) != expected["bytes"]:
            raise ValueError("SGLANG_REQ08_WORKER_ASSET_INVALID")
    base_path = ROOT / "guard_lifecycle_base.py"
    base = types.ModuleType("_sglang_req08_context")
    base.__file__ = str(base_path)
    exec(compile(identity._dependency(base_path, sensor.BASE_SHA256), base.__file__,
                 "exec", dont_inherit=True), vars(base))
    actual_context = base._context()
    scopes = settings["scopes"]
    if frontend and any(scope["context_sha256"] != sha256_hex(canonical_json(actual_context))
                        for scope in scopes.values()):
        raise ValueError("SGLANG_REQ08_WORKER_FRONTEND_CONTEXT_CHANGED")
    key_file = sensor.session_paths("req08")[1]
    session, key, key_sha = identity.decode_key(identity._read_key(base, key_file))
    if session != settings["session"] or key_sha != settings["key_sha256"]:
        raise ValueError("SGLANG_REQ08_WORKER_KEY_INVALID")
    permits = ROOT / "owned_a_case_permits" / session
    _directory(permits)
    _directory(ROOT / "data" / session)
    membership = sensor.SglangReuseANativeMembershipCohort(ROOT / "owned_a_membership", scopes, session)
    for member in membership.members.values():
        _directory(member.directory)
    registry = CaseInvocationRegistry(
        scopes, key=key, directory=permits,
        fingerprint=lambda domain, body: identity.fingerprint(key, domain, body),
        context_provider=base._context,
    )

    def middleware(app):
        return OwnedInvocationMiddleware(app, registry=registry,
            emit=lambda event, data: sensor._BASE._OBSERVER.emit(event, data))

    if sensor.install(slot="req08", expected_key_sha256=key_sha,
                      helper_source=identity._dependency(ROOT / "owned_a" / "sglang_reuse_a_identity_sensor.py",
                                                          sensor.HELPER_SHA256),
                      allow_sealed=True, request_context=registry.request_context,
                      asgi_middleware=middleware, native_membership=membership) is not True:
        raise ValueError("SGLANG_REQ08_WORKER_INSTALL_FAILED")

    def attach(app):
        if not frontend:
            raise ValueError("SGLANG_REQ08_WORKER_FRONTEND_REQUIRED")
        module = sys.modules.get(HTTP_SERVER)
        if module is None or vars(module).get("app") is not app:
            raise ValueError("SGLANG_REQ08_WORKER_ASGI_APP_INVALID")
        source = identity._dependency(vars(module)["__file__"], settings["http_source_sha256"])
        if len(source) != settings["http_source_bytes"]:
            raise ValueError("SGLANG_REQ08_WORKER_ASGI_SOURCE_INVALID")
        checked = {}
        for path, pin in settings["tokenizer_sources"].items():
            name = path.removesuffix(".py").replace("/", ".")
            installed = sys.modules.get(name)
            if installed is None or len(identity._dependency(vars(installed)["__file__"], pin["sha256"])) != pin["size"]:
                raise ValueError("SGLANG_REQ08_WORKER_TOKENIZER_SOURCE_INVALID")
            checked[path] = pin
        fields = vars(app)
        middlewares = fields.get("user_middleware")
        if (fields.get("middleware_stack") is not None or type(middlewares) is not list
                or any(entry.cls is sensor.Middleware for entry in middlewares)):
            raise ValueError("SGLANG_REQ08_WORKER_ASGI_ALREADY_STARTED")
        app.add_middleware(sensor.Middleware)
        if not any(entry.cls is sensor.Middleware for entry in middlewares):
            raise ValueError("SGLANG_REQ08_WORKER_ASGI_ATTACHMENT_FAILED")
        return {"context": base._context(), "http_source_sha256": settings["http_source_sha256"],
                "worker_settings_sha256": expected_sha256,
                "tokenizer_sources_sha256": sha256_hex(canonical_json(checked))}

    return attach
