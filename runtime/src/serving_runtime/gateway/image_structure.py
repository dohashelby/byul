"""Check bounded container structure without decoding pixels or entropy data."""


def complete_image(data: bytes, mime: str) -> bool:
    if mime == "jpeg":
        # Full entropy validation remains with the engine decoder.
        return (data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9")
                and b"\xff\xda" in data[2:-2])
    if mime == "webp":
        return _complete_webp(data)
    if mime != "png" or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    pos, count, pixels = 8, 0, False
    while pos + 12 <= len(data):
        size = int.from_bytes(data[pos:pos + 4], "big")
        tag = data[pos + 4:pos + 8]
        end = pos + 12 + size
        if end > len(data):
            return False
        if count == 0 and (tag != b"IHDR" or size != 13):
            return False
        if count and tag == b"IHDR":
            return False
        pixels = pixels or (tag == b"IDAT" and size > 0)
        if tag == b"IEND":
            return size == 0 and pixels and end == len(data)
        pos, count = end, count + 1
    return False


def _complete_webp(data: bytes) -> bool:
    if (len(data) < 20 or data[:4] != b"RIFF" or data[8:12] != b"WEBP"
            or int.from_bytes(data[4:8], "little") != len(data) - 8):
        return False
    pos, pixels = 12, False
    while pos + 8 <= len(data):
        tag = data[pos:pos + 4]
        size = int.from_bytes(data[pos + 4:pos + 8], "little")
        if pos + 8 + size > len(data):
            return False
        pixels = pixels or (tag in (b"VP8 ", b"VP8L", b"ANMF") and size > 0)
        pos += 8 + size + (size % 2)
    return pos == len(data) and pixels
