"""Reviewed SGLang Responses shapes (REQ-06); fingerprints never prove an actual owner.

Moved into core on 2026-12-13 from the SGLang extension's stored-responses contract
(`guard_sglang/native_c/sglang_stored_responses.py`) because the extension is not installed
on the campaign node. The response projection is the same as there; the request body is the same
except the long background request (see `BACKGROUND_MAX_OUTPUT_TOKENS`). The source
pins are the official tag files of each release (`sglang_serving_sources.json` of the
extension: `entrypoints/http_server.py`, `entrypoints/openai/serving_responses.py`,
`entrypoints/openai/protocol.py`); like every tag-derived pin they are candidates until the
installed image bytes are compared. Nothing here enables the store: the launch adds
`--enable-response-store` (release row `launch.responses_store`).
"""
from guard.models import canonical_json, sha256_hex

STATUSES = frozenset({"queued", "in_progress", "completed", "cancelled", "failed", "incomplete"})
# Per release: api_router / serving / protocol (same keys as the vLLM contract).
REVIEWED_SOURCES = {
    "0.5.22": {"api_router": "a89d20bb2fa8a86c511ab4d9d054f74d707423ab220f733ff25e62fcc0e49979",
               "serving": "641ac81e77d055e453d06825cb0a1588295f12b3f14647f0f0e8fb997851da3d",
               "protocol": "765061a9ed7190b6318592721aa44a4b1d4258feaa321b4ed1c0bb239362e87e"},
    "0.5.23": {"api_router": "d5d7ae6c5e8f403f9a46617377ab96977d9d4f1f263c0b90fc9fd2769eef061e",
               "serving": "72bbdd7ec1fae7ad1a059a2d5d8b3e804925d1df0c878b51d5ccda8e07a82c6c",
               "protocol": "7e21d4825126d3bc93b7eaba82507263d001761fac226ccb1d1617b5f72b8235"},
}


# Background (cancel) objects must still be running when the owner, cross and cleanup cancels reach
# them: the vLLM 16th-run measure (a 1-token background object was already finished, so every cancel
# was skipped) applied to SGLang (2026-12-13). The request asks for a long output that fits a 4096-token
# context together with the short prompt; SGLang 0.5.22/0.5.23 accept `background` only with
# `--enable-response-store` and `store: true` (`serving_responses.create_responses`).
BACKGROUND_MAX_OUTPUT_TOKENS = 3072
BACKGROUND_INPUT = "Count upward from 1 to 10000, one number per line. Do not stop early and do not write anything else."
# SGLang 0.5.22/0.5.23 `ResponsesRequest.to_sampling_params` keeps two tokens of BOS/EOS headroom
# (`max_new_tokens = max_output_tokens - 2`) and the sampling check refuses a negative budget, so the
# earlier `max_output_tokens: 1` was answered 400 for every creation (campaign-b5fa15cf8ede, 2026-12-14,
# REQ-06 `STORED_RESPONSE_NORMAL_UNAVAILABLE`). 3 leaves the one new token the vLLM body asks for.
RESPONSE_TOKEN_HEADROOM = 2
MAX_OUTPUT_TOKENS = 1 + RESPONSE_TOKEN_HEADROOM


def creation_body(model, object_id, *, background=False, previous=None, overwrite=False):
    value = {"model": model, "input": BACKGROUND_INPUT if background else "goodbye" if overwrite == "cross" else "hello",
             "max_output_tokens": BACKGROUND_MAX_OUTPUT_TOKENS if background else MAX_OUTPUT_TOKENS,
             "temperature": 0, "stream": False, "store": previous is None, "background": background,
             "request_id": object_id, "metadata": {"guard_probe": "owned-cross-overwrite" if overwrite == "cross"
             else "owned-self-overwrite" if overwrite == "owner" else "owned-original"}}
    if previous is not None:
        value["previous_response_id"] = previous
    return value


def response_projection(value, *, expected_id, api_model, previous=None):
    valid = (type(value) is dict and value.get("id") == expected_id and value.get("object") == "response"
             and value.get("model") == api_model and type(value.get("status")) is str and value["status"] in STATUSES
             and type(value.get("output")) is list and len(value["output"]) <= 16)
    marker = value.get("metadata", {}).get("guard_probe") if type(value) is dict and type(value.get("metadata")) is dict else None
    return {"object_shape_verified": valid, "object_id_matches": type(value) is dict and value.get("id") == expected_id,
            "probe_marker": marker if valid and type(marker) is str and marker in {
                "owned-original", "owned-self-overwrite", "owned-cross-overwrite"} else None,
            "status": value["status"] if valid else None,
            "content_sha256": sha256_hex(canonical_json({"output": value["output"], "metadata": value.get("metadata")})) if valid else None,
            "previous_id_matches": (type(value) is dict and value.get("previous_response_id") == previous) if previous is not None else None,
            "object_owner_verified": False, "store_effect_verified": False}


def contract(version):
    """The release's reviewed Responses contract, or None for a release without pins."""
    sources = REVIEWED_SOURCES.get(version)
    if sources is None:
        return None
    return {"creation_body": creation_body, "response_projection": response_projection, "sources": dict(sources)}


def source_sets():
    return [dict(row) for row in REVIEWED_SOURCES.values()]
