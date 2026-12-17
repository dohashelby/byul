"""Validate a performance plan and resolve the immutable prompt bundle."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


PLAN_SCHEMA = "runtime-perf-plan/1.0"


class PlanError(ValueError):
    """The comparison plan is malformed or unsafe to use."""


@dataclass(frozen=True)
class Mode:
    gateway_url: str
    description: str


@dataclass(frozen=True)
class PerfPlan:
    source_sha256: str
    modes: dict[str, Mode]
    model: str
    prompts: tuple[str, ...]
    prompt_bundle_sha256: str
    prompt_source: str
    max_tokens: int
    # None omits the option. An explicit value must satisfy all modes' policies.
    temperature: float | None
    n: int
    concurrency: int
    request_timeout_s: float


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PlanError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise PlanError(f"non-standard JSON constant is not allowed: {value}")


def _load_json(raw: bytes, description: str) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except UnicodeDecodeError as error:
        raise PlanError(f"{description} must be UTF-8") from error
    except (json.JSONDecodeError, RecursionError) as error:
        raise PlanError(f"{description} is not valid JSON: {error}") from error


def _positive_integer(value: object, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise PlanError(f"{field} must be a positive integer")
    return value


def _positive_number(value: object, field: str) -> float:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(float(value))
        or float(value) <= 0
    ):
        raise PlanError(f"{field} must be a positive finite number")
    return float(value)


def validate_gateway_url(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise PlanError(f"{field} must be a non-empty URL")
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError as error:
        raise PlanError(f"{field} is not a valid URL") from error
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise PlanError(f"{field} must be an http(s) base URL without credentials, query, or fragment")
    return value.rstrip("/")


def _prompts(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or any(not isinstance(item, str) or not item for item in value):
        raise PlanError(f"{field} must be a non-empty array of non-empty strings")
    return tuple(value)


def load_plan(path: str | Path) -> PerfPlan:
    """Load and strictly validate one runtime-perf-plan/1.0 document."""

    plan_path = Path(path)
    try:
        raw = plan_path.read_bytes()
    except OSError as error:
        raise PlanError(f"performance plan could not be read: {type(error).__name__}") from error
    document = _load_json(raw, "performance plan")
    if not isinstance(document, dict):
        raise PlanError("performance plan must be a JSON object")
    allowed = {
        "schema",
        "modes",
        "model",
        "prompts",
        "prompt_file",
        "max_tokens",
        "temperature",
        "n",
        "concurrency",
        "request_timeout_s",
    }
    unknown = sorted(set(document) - allowed)
    if unknown:
        raise PlanError(f"unknown performance plan field(s): {', '.join(unknown)}")
    required = {"schema", "modes", "model", "max_tokens", "n"}
    missing = sorted(required - set(document))
    if missing:
        raise PlanError(f"missing performance plan field(s): {', '.join(missing)}")
    if document["schema"] != PLAN_SCHEMA:
        raise PlanError(f"schema must be {PLAN_SCHEMA}")

    raw_modes = document["modes"]
    gateway_modes = {"B0", "B1", "B2"}
    if not isinstance(raw_modes, dict) or set(raw_modes) not in (gateway_modes, gateway_modes | {"DIRECT"}):
        raise PlanError("modes must contain B0, B1, B2 and optionally DIRECT")
    modes: dict[str, Mode] = {}
    for name in ("B0", "B1", "B2", "DIRECT"):
        if name not in raw_modes:
            continue
        item = raw_modes[name]
        url_field = "engine_url" if name == "DIRECT" else "gateway_url"
        if not isinstance(item, dict) or set(item) != {url_field, "description"}:
            raise PlanError(f"modes.{name} must contain {url_field} and description")
        description = item["description"]
        if not isinstance(description, str) or not description.strip():
            raise PlanError(f"modes.{name}.description must be a non-empty string")
        modes[name] = Mode(validate_gateway_url(item[url_field], f"modes.{name}.{url_field}"), description)
    if "DIRECT" in modes and any(
        modes["DIRECT"].gateway_url == modes[name].gateway_url for name in gateway_modes
    ):
        raise PlanError("DIRECT must have a separate endpoint")

    model = document["model"]
    if not isinstance(model, str) or not model.strip():
        raise PlanError("model must be a non-empty string")
    has_inline = "prompts" in document
    has_file = "prompt_file" in document
    if has_inline == has_file:
        raise PlanError("exactly one of prompts or prompt_file is required")
    if has_inline:
        prompts = _prompts(document["prompts"], "prompts")
        prompt_source = "inline"
    else:
        prompt_file = document["prompt_file"]
        if not isinstance(prompt_file, str) or not prompt_file:
            raise PlanError("prompt_file must be a non-empty path")
        prompt_path = Path(prompt_file)
        if not prompt_path.is_absolute():
            prompt_path = plan_path.parent / prompt_path
        try:
            prompt_raw = prompt_path.read_bytes()
        except OSError as error:
            raise PlanError(f"prompt_file could not be read: {type(error).__name__}") from error
        prompts = _prompts(_load_json(prompt_raw, "prompt_file"), "prompt_file")
        prompt_source = "file"

    temperature = document.get("temperature")
    if temperature is not None and (
        not isinstance(temperature, (int, float))
        or isinstance(temperature, bool)
        or not math.isfinite(float(temperature))
    ):
        raise PlanError("temperature must be a finite number or null")
    prompt_encoding = json.dumps(list(prompts), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return PerfPlan(
        source_sha256=hashlib.sha256(raw).hexdigest(),
        modes=modes,
        model=model,
        prompts=prompts,
        prompt_bundle_sha256=hashlib.sha256(prompt_encoding).hexdigest(),
        prompt_source=prompt_source,
        max_tokens=_positive_integer(document["max_tokens"], "max_tokens"),
        temperature=None if temperature is None else float(temperature),
        n=_positive_integer(document["n"], "n"),
        concurrency=_positive_integer(document.get("concurrency", 2), "concurrency"),
        request_timeout_s=_positive_number(document.get("request_timeout_s", 300), "request_timeout_s"),
    )
