"""Configuration for the image-input feature switch."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MultimodalOpeningPolicy:
    enabled: bool = False
    max_images: int = 4
    max_image_bytes: int = 1024 * 1024
    max_total_bytes: int = 2 * 1024 * 1024


def parse_multimodal_opening(value: Any) -> MultimodalOpeningPolicy:
    limits = ("max_images", "max_image_bytes", "max_total_bytes")
    if not isinstance(value, dict) or value.keys() - {"enabled", *limits} or type(value.get("enabled")) is not bool:
        raise ValueError("field_opening.multimodal requires a boolean enabled flag and supports image limits")
    for name in value.keys() & set(limits):
        if type(value[name]) is not int or value[name] <= 0:
            raise ValueError(f"field_opening.multimodal.{name} must be a positive integer")
    return MultimodalOpeningPolicy(**value)
