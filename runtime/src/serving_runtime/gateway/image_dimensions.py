"""Read image dimensions without decompressing pixels."""

_JPEG_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


def _jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    cursor = 2
    while cursor + 3 < len(data) and data[cursor] == 0xFF:
        cursor += 1
        marker = data[cursor]
        if marker == 0xFF:
            continue
        cursor += 1
        if marker in {0xDA, 0xD9}:
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        length = int.from_bytes(data[cursor:cursor + 2], "big")
        if length < 2 or cursor + length > len(data):
            break
        if marker in _JPEG_SOF and length >= 8:
            height = int.from_bytes(data[cursor + 3:cursor + 5], "big")
            width = int.from_bytes(data[cursor + 5:cursor + 7], "big")
            return width, height
        cursor += length
    return None


def _webp_dimensions(data: bytes) -> tuple[int, int] | None:
    cursor = 12
    while cursor + 8 <= len(data):
        tag = data[cursor:cursor + 4]
        size = int.from_bytes(data[cursor + 4:cursor + 8], "little")
        start = cursor + 8
        if start + size > len(data):
            return None
        header = data[start:start + min(size, 10)]
        if tag == b"VP8X" and len(header) == 10:
            return int.from_bytes(header[4:7], "little") + 1, int.from_bytes(header[7:10], "little") + 1
        if tag == b"VP8L" and len(header) >= 5 and header[0] == 0x2F:
            packed = int.from_bytes(header[1:5], "little")
            return (packed & 0x3FFF) + 1, ((packed >> 14) & 0x3FFF) + 1
        if tag == b"VP8 " and len(header) == 10 and header[3:6] == b"\x9d\x01\x2a":
            return int.from_bytes(header[6:8], "little") & 0x3FFF, int.from_bytes(header[8:10], "little") & 0x3FFF
        cursor = start + size + (size % 2)
    return None


def image_dimensions(data: bytes, mime: str) -> tuple[int, int] | None:
    if mime == "png":
        if len(data) >= 24 and data[8:16] == b"\x00\x00\x00\x0dIHDR":
            return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        return None
    if mime == "jpeg":
        return _jpeg_dimensions(data)
    return _webp_dimensions(data)
