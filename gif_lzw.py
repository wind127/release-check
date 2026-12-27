"""Strict end-of-data check for one bounded GIF image, without rendering."""


def validate_lzw(data, min_bits, width, height, colors):
    """Check concatenated image-data sub-block payloads, or raise ValueError."""
    if not (isinstance(data, (bytes, bytearray)) and 0 < len(data) < 8 << 20
            and all(type(x) is int for x in (min_bits, width, height, colors))
            and 2 <= min_bits <= 8 and 1 <= width <= 2048 and 1 <= height <= 2048
            and 2 <= colors <= 256 and not colors & (colors - 1)):
        raise ValueError("GIF LZW parameters")
    clear = 1 << min_bits
    stop = clear + 1
    bits, free = min_bits + 1, stop + 1
    lengths = [0] * 4096
    # Every dictionary string consists only of already checked palette indices.
    # Its length suffices to check the exact output size without expanding it.
    pos = acc = available = previous = pixels = 0
    target = width * height
    first = True
    while True:
        while available < bits:
            if pos == len(data):
                raise ValueError("GIF LZW missing end code")
            acc |= data[pos] << available
            pos += 1
            available += 8
        code = acc & ((1 << bits) - 1)
        acc >>= bits
        available -= bits
        if first and code != clear:
            raise ValueError("GIF LZW missing clear code")
        first = False
        if code == stop:
            # No full byte may follow EOI. Only zero padding in its last byte.
            if pixels != target or pos != len(data) or acc:
                raise ValueError("GIF LZW pixel count or trailing data")
            return
        if pixels == target:
            raise ValueError("GIF LZW code after last pixel")
        if code == clear:
            bits, free, previous = min_bits + 1, stop + 1, 0
            continue
        if code < clear:
            if code >= colors:
                raise ValueError("GIF LZW palette index")
            size = 1
        elif code < free:
            size = lengths[code]
        elif code == free and previous:
            size = previous + 1  # The KwKwK case.
        else:
            raise ValueError("GIF LZW invalid dictionary code")
        pixels += size
        if pixels > target:
            raise ValueError("GIF LZW output too large")
        if previous and free < 4096:
            lengths[free] = previous + 1
            free += 1
            if bits < 12 and free == 1 << bits:
                bits += 1
        previous = size
