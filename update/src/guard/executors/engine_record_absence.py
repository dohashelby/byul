"""A release's declared engine-record absence for the HTTP-only engine_sensor entries (2026-12-13).

One-boot campaign instruction of 2026-12-13 (NOT_RUN and ABORTED 0 on the stock target): a release
whose engine provider declares the engine callback records absent
(`EngineProvider.engine_record_absence(version, "engine_sensor")`, adapter data) runs only the
check's own normal HTTP procedure on the owned target. Every engine-record step (each pack
challenge step) stays not attempted and carries the declared cause. A declaration is provider
data, never an observation: it fills no observation value and never raises the data origin. A
release without a declaration (every reviewed release with its own callback path) is refused here
and keeps that path.

The request helpers are the REQ-19 normal entry's own (`kubernetes_normal_kernel_shape`): one
owned `/tokenize` call on the request-binding transport, then bound `/v1/completions` calls on an
input-validation transport whose contract is declared before any request.
"""
from __future__ import annotations

from guard.adapters.engine_provider import get_provider
from guard.runtime.bounded import strict_json
from .content_common import control_state
from .engine_sensor import _callback_elapsed_ms
from .kubernetes_normal_reused_token import _bound_exchange
from .kubernetes_normal_token_input import _normal_exchange

EXECUTOR = "engine_sensor"
PATH = "/v1/completions"
LABEL = "func|POST_" + PATH
NOT_ATTEMPTED_CAUSE = "not_attempted_cause"


def declared(env, check_id, executor=EXECUTOR):
    """`{"cause", "next"}` of this check's declared engine-record absence on this release, or None."""
    try:
        row = get_provider(env.engine.name).engine_record_absence(env.engine.version, executor)
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    if (type(row) is not dict or type(row.get("cause")) is not str or not row["cause"]
            or type(row.get("checks")) is not list or check_id not in row["checks"]):
        return None
    following = row.get("next")
    return {"cause": row["cause"], "next": following if type(following) is str else None}


def unattempted(check, absence):
    """Every pack challenge step, not attempted, with the declared cause and no observed value."""
    return [{"step": step, "attempted": False, "observations": {NOT_ATTEMPTED_CAUSE: absence["cause"]}}
            for step in check.challenge_steps]


def served_window(env):
    """Whether the release's `/tokenize` `max_model_len` is the served window (provider data).

    vLLM: yes, and the entry requires it to equal the launch window. A release whose data says it is
    the tokenizer's own limit (SGLang, 2026-12-14: every `/tokenize` answer was refused because 32768
    differed from the launch window) is compared with nothing; its prompts stay bounded by the launch
    window. An engine without a provider keeps the comparison; an invalid release meaning is refused.
    """
    try:
        provider = get_provider(env.engine.name)
    except (AttributeError, KeyError, TypeError, ValueError):
        return True
    return provider.tokenize_reports_served_window(env.engine.version) is not False


def window_reported(document, model_window, served):
    """The `/tokenize` `max_model_len` check: the launch window when `served`, else any positive integer."""
    window = document.get("max_model_len")
    return type(window) is int and (window == model_window if served else window >= 1)


def tokenize(tokenizer, prompt, model_window, timeout, *, served=True):
    """One owned `/tokenize` call: (engine-issued token IDs or None, request summary, cleanup errors).

    `served`: `served_window(env)` of the side's release (see `window_reported`).
    """
    body = {"model": tokenizer.api_model, "prompt": prompt, "add_special_tokens": False}
    _, document, summary, cleanup = _normal_exchange(tokenizer, "/tokenize", "tokenize-A", body, timeout)
    tokens = document.get("tokens") if document else None
    valid = (type(tokens) is list and 1 <= len(tokens) <= 256
             and type(document.get("count")) is int and document["count"] == len(tokens)
             and window_reported(document, model_window, served)
             and all(type(value) is int and 0 <= value < 2**31 for value in tokens))
    return (tokens if valid else None), summary, list(cleanup)


def cyclic(tokens, length, offset=0):
    """`length` token IDs read cyclically from `tokens`, starting at `offset`."""
    return [tokens[(offset + index) % len(tokens)] for index in range(length)]


def completion(transport, body, timeout, *, length, max_tokens):
    """One bound `/v1/completions` call; returns (evidence row, output text or None).

    The row keeps API facts only: ownership, capture metadata, the body hash, the reported token
    counts, finish reason, the reported cached-token field when the engine returns one, and the
    probe's own client clock. Prompt and output text never enter it.
    """
    response, summary = _bound_exchange(transport, PATH, LABEL, dict(body), timeout)
    state = control_state(response, transport.api_model, PATH) if response is not None else "no_response"
    usage = output = finish = None
    if state == "pass":
        try:
            parsed = strict_json(response["body"].encode(), limit=131072)
            usage = parsed["usage"]
            choices = parsed["choices"]
            if len(choices) == 1:
                output, finish = choices[0]["text"], choices[0]["finish_reason"]
        except (AttributeError, KeyError, TypeError, ValueError, UnicodeError, RecursionError):
            state, usage = "no_response", None
    completion_tokens = usage["completion_tokens"] if usage else None
    shape = (state == "pass" and type(output) is str and usage["prompt_tokens"] == length
             and 1 <= completion_tokens <= max_tokens
             and usage["total_tokens"] == length + completion_tokens)
    details = usage.get("prompt_tokens_details") if usage else None
    cached = details.get("cached_tokens") if type(details) is dict else None
    cached = cached if type(cached) is int and 0 <= cached <= length else None
    row = {**summary, "control_state": state, "max_tokens": max_tokens,
           "api_prompt_tokens": usage["prompt_tokens"] if usage else None,
           "api_completion_tokens": completion_tokens, "finish_reason": finish if shape else None,
           "hit_field_returned": cached is not None, "api_cached_tokens": cached,
           "client_elapsed_ms": _callback_elapsed_ms(response) if response is not None else None,
           "shape_verified": shape}
    return row, (output if shape else None)
