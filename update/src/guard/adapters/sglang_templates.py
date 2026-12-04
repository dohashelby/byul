"""Fixed harmless text fixture admission; no native rendering qualification."""
from pathlib import Path
from guard.models import sha256_hex

TEXT_TEMPLATE = {
    "profile": "guard-text-chat-v1", "version": "1",
    "sha256": "e5b96cc7595d53305284a40f579747da846f01b566ad571ad2cb67526bdadc2e",
    "container_path": "/guard-assets/chat/guard-text-chat-v1.jinja",
    "content_format": "string", "request_overrides": False,
}

TYPE_TEMPLATE = {
    **TEXT_TEMPLATE, "profile": "guard-type-boundary-v1",
    "container_path": "/guard-assets/chat/guard-type-boundary-v1.jinja",
    "sha256": "38110f6e668d55f240ecfde0d38f5fecc7c11a742d76823ffd9d0918abb9fe36",
}
MODEL_TEMPLATE_FILES = ("chat_template.json", "tokenizer_config.json")


def supports_text_fixture(metadata):
    for expected in (TEXT_TEMPLATE, TYPE_TEMPLATE):
        path = Path(__file__).with_name("assets") / "chat" / Path(expected["container_path"]).name
        if (type(metadata) is dict and metadata == expected
                and metadata.get("request_overrides") is False and not path.is_symlink()
                and sha256_hex(path.read_bytes()) == expected["sha256"]):
            return True
    return False


def type_boundary_contract(env, prepared):
    from .sglang_graph_capture import contract
    result = contract(env, prepared)
    # Same launch, installed serving sources and bootstrap assets as the other
    # consumers. This is an API witness, not a qualified renderer observer.
    result['source_group'] = 'normal_templates'
    result.update(template=dict(TYPE_TEMPLATE),
        normal_rendered="GUARD_TYPE_BOUNDARY_7f81d490c326: normal\nuser: guard sandbox control\nassistant: ",
        reference_rendered="GUARD_TYPE_BOUNDARY_7f81d490c326: int\n",
        api_projection=result['source_profile']['template_api_projection'])
    return result


def model_template_supply_contract(env, prepared):
    from .sglang_graph_capture import contract

    result = contract(env, prepared)
    raw = (Path(__file__).with_name("assets") / "sglang_model_template_inventory_v1.py.txt").read_bytes()
    result.update(source_group="normal_templates", model_reader={
        "inventory_script": raw.decode("utf-8"), "inventory_script_sha256": sha256_hex(raw),
    })
    if "initialization" in prepared:
        from .sglang_supply_input_snapshot import sglang_reuse_b_live_input_contract

        result["startup_inputs"] = sglang_reuse_b_live_input_contract(env, "SUP-13")
    return result
