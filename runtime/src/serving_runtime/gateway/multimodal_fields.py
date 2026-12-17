"""Validate inline chat images before any tokenizer or inference dispatch."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Any

from serving_runtime.gateway.agent_audit import AuditDigestKey
from serving_runtime.gateway.image_dimensions import image_dimensions
from serving_runtime.gateway.image_structure import complete_image
from serving_runtime.policy.multimodal_opening import MultimodalOpeningPolicy

_IMAGE_DOMAIN = b"serving-runtime/chat-image/v1\x00"
_MIME_PREFIX = "data:image/"
_ENCODING_SUFFIX = ";base64"
_MAX_IMAGE_SIDE = 8192
_MAX_IMAGE_PIXELS = 16_777_216


@dataclass(frozen=True)
class _InlineImage:
    uri: str
    encoded_at: int
    mime: str
    size: int


class ImageValidationError(ValueError):
    def __init__(self, reason_code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.status = status


def _image_header(part: dict[str, Any]) -> _InlineImage:
    image_url = part.get("image_url")
    if set(part) != {"type", "image_url"} or not isinstance(image_url, dict) or set(image_url) != {"url"}:
        raise ImageValidationError("IMAGE_PART_INVALID", "image_url part must contain one URL string")
    uri = image_url["url"]
    if not isinstance(uri, str):
        raise ImageValidationError("IMAGE_PART_INVALID", "image_url part must contain one URL string")

    colon = uri.find(":", 0, 9)
    scheme = uri[:colon].lower() if colon >= 0 else ""
    if scheme in {"http", "https"}:
        raise ImageValidationError("IMAGE_HTTP_URL_DENIED", "HTTP and HTTPS image URLs are disabled")
    if scheme == "file":
        raise ImageValidationError("IMAGE_FILE_URL_DENIED", "file image URLs are disabled")
    if scheme != "data":
        raise ImageValidationError("IMAGE_URL_SCHEME_DENIED", "image URL must be an inline data URI")

    comma = uri.find(",", 0, 64)
    header = uri[:comma] if comma >= 0 else ""
    if not header.startswith(_MIME_PREFIX) or not header.endswith(_ENCODING_SUFFIX):
        raise ImageValidationError("IMAGE_DATA_URI_INVALID", "image data URI must specify a MIME type and base64")
    mime = header[len(_MIME_PREFIX):-len(_ENCODING_SUFFIX)]
    if mime not in {"png", "jpeg", "webp"}:
        raise ImageValidationError("IMAGE_MIME_UNSUPPORTED", "only PNG, JPEG and WebP images are supported")

    encoded_at = comma + 1
    encoded_size = len(uri) - encoded_at
    if not encoded_size or encoded_size % 4:
        raise ImageValidationError("IMAGE_BASE64_INVALID", "image data must be valid base64")
    padding = 2 if uri.endswith("==") else int(uri.endswith("="))
    return _InlineImage(uri, encoded_at, mime, encoded_size // 4 * 3 - padding)


def _has_expected_magic(image: bytes, mime: str) -> bool:
    if mime == "png":
        return image.startswith(b"\x89PNG\r\n\x1a\n")
    if mime == "jpeg":
        return image.startswith(b"\xff\xd8\xff")
    return image.startswith(b"RIFF") and image[8:12] == b"WEBP"


def _summarize_image(image: _InlineImage, key: AuditDigestKey | None) -> dict[str, Any]:
    try:
        decoded = base64.b64decode(image.uri[image.encoded_at:], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ImageValidationError("IMAGE_BASE64_INVALID", "image data must be valid base64") from exc
    if len(decoded) != image.size:
        raise ImageValidationError("IMAGE_BASE64_INVALID", "image data must be valid base64")
    if not _has_expected_magic(decoded, image.mime):
        raise ImageValidationError("IMAGE_FORMAT_MISMATCH", "image header does not match the declared MIME type")
    dimensions = image_dimensions(decoded, image.mime)
    if dimensions is None or min(dimensions) <= 0:
        raise ImageValidationError("IMAGE_DIMENSIONS_INVALID", "image dimensions could not be read")
    width, height = dimensions
    if max(width, height) > _MAX_IMAGE_SIDE or width * height > _MAX_IMAGE_PIXELS:
        raise ImageValidationError("IMAGE_DIMENSIONS_EXCEEDED", "image dimensions exceed the Gateway limit", 413)
    if not complete_image(decoded, image.mime):
        raise ImageValidationError("IMAGE_CONTAINER_INVALID", "image container is incomplete or malformed")
    summary: dict[str, Any] = {"bytes": image.size}
    if key is not None and (digest := key.digest(_IMAGE_DOMAIN, decoded)) is not None:
        summary["hmac_sha256"] = digest
    return summary


def _user_parts(messages: object):
    if not isinstance(messages, list):
        return
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "user":
            continue
        content = message.get("content")
        if not isinstance(content, list):
            continue
        if not content:
            raise ImageValidationError("IMAGE_PART_INVALID", "user content parts must be non-empty")
        for part in content:
            if not isinstance(part, dict):
                raise ImageValidationError("IMAGE_PART_INVALID", "content part must be a text or image_url object")
            if part.get("type") == "text" and set(part) == {"type", "text"} and isinstance(part["text"], str):
                continue
            if part.get("type") != "image_url":
                raise ImageValidationError("IMAGE_PART_INVALID", "content part must be a text or image_url object")
            yield part


def validate_images(
    messages: object, policy: MultimodalOpeningPolicy, key: AuditDigestKey | None
) -> dict[str, Any] | None:
    images = []
    total = 0
    for part in _user_parts(messages):
        if len(images) >= policy.max_images:
            raise ImageValidationError("IMAGE_COUNT_EXCEEDED", "image count exceeds the policy limit", 413)
        image = _image_header(part)
        if image.size > policy.max_image_bytes:
            raise ImageValidationError("IMAGE_TOO_LARGE", "image exceeds the per-image byte limit", 413)
        total += image.size
        if total > policy.max_total_bytes:
            raise ImageValidationError("IMAGE_TOTAL_TOO_LARGE", "images exceed the aggregate byte limit", 413)
        images.append(image)

    if not images:
        return None
    return {
        "count": len(images),
        "total_bytes": total,
        "images": [_summarize_image(image, key) for image in images],
    }
