"""Configuration for the image-input feature switch."""

from dataclasses import dataclass


@dataclass(frozen=True)
class MultimodalOpeningPolicy:
    enabled: bool = False


def parse_multimodal_opening(value: object) -> MultimodalOpeningPolicy:
    if not isinstance(value, dict) or value.keys() != {"enabled"} or type(value["enabled"]) is not bool:
        raise ValueError("field_opening.multimodal must contain a boolean enabled flag")
    return MultimodalOpeningPolicy(enabled=value["enabled"])
