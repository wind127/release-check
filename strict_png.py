"""Bounded structural checks for static PNGs, independent of OCR and sign-off.

The caller still inspects textual chunks and EXIF using media._segments.
Unparsed ancillary formats (including private blocks, ICC and APNG) are gaps.
"""
import struct
import zlib


_DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
          (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
_TEXT = {b'tEXt', b'zTXt', b'iTXt'}
_SINGLE = {b'PLTE', b'tRNS', b'gAMA', b'cHRM', b'pHYs', b'sRGB', b'sBIT', b'bKGD', b'eXIf'}
_CHUNK = 65536


def _require(ok):
    if not ok:
        raise ValueError('incomplete PNG inspection')


def _check_pixels(parts, width, height, bpp, interlace):
    """Require one complete deflate stream and exactly the specified scanlines."""
    passes = _ADAM7 if interlace else ((0, 0, 1, 1),)
    rows = []
    expected = 0
    for x, y, dx, dy in passes:
        if width <= x or height <= y:
            continue
        pixels = (width - x + dx - 1) // dx
        stride = 1 + (pixels * bpp + 7) // 8
        end = expected + stride * ((height - y + dy - 1) // dy)
        rows.append(range(expected, end, stride))
        expected = end
    offsets = (offset for group in rows for offset in group)
    row = next(offsets, None)
    dec = zlib.decompressobj()
    pos = 0
    for part in parts:
        for start in range(0, len(part), _CHUNK):
            pending = part[start:start + _CHUNK]
            while pending:
                block = dec.decompress(pending, min(_CHUNK, expected - pos + 1))
                pending = dec.unconsumed_tail
                _require(not dec.unused_data and (block or not pending))
                end = pos + len(block)
                _require(end <= expected)
                while row is not None and row < end:
                    _require(block[row - pos] <= 4)
                    row = next(offsets, None)
                pos = end
    _require(dec.eof and not dec.unused_data and not dec.unconsumed_tail)
    _require(pos == expected and row is None)


def _validate(data):
    _require(data.startswith(b'\x89PNG\r\n\x1a\n') and len(data) <= 12 << 20)
    view = memoryview(data)
    pos = 8
    palette = 0
    seen = set()
    image = []
    ended = False
    for i in range(65536):
        size, tag = struct.unpack_from('>I4s', view, pos)
        end = pos + 8 + size
        _require(end + 4 <= len(view))
        _require(zlib.crc32(view[pos+4:end]) == struct.unpack_from('>I', view, end)[0])
        body = view[pos+8:end]
        pos = end + 4
        if i == 0:
            _require(tag == b'IHDR' and size == 13)
            w, h, depth, color, compression, filt, interlace = struct.unpack('>IIBBBBB', body)
            _require(0 < w <= 65535 and 0 < h <= 65535 and w * h <= 22_000_000)
            _require(depth in _DEPTHS.get(color, ()) and compression == filt == 0 and interlace <= 1)
            continue
        if tag == b'IDAT':
            _require(not ended and (color != 3 or palette))
            image.append(body)
            continue
        if tag == b'IEND':
            _require(size == 0 and pos == len(view) and image)
            _check_pixels(image, w, h, depth * _CHANNELS[color], interlace)
            return
        if image:
            ended = True
        if tag in _TEXT:
            continue  # Parsed, decompressed and scanned by media.inspect_media.
        _require(tag in _SINGLE and tag not in seen)
        seen.add(tag)
        if tag == b'eXIf':
            _require(size >= 8)
            continue
        _require(not image)
        if tag == b'PLTE':
            _require(color in (2, 3, 6) and not (seen & {b'tRNS', b'bKGD'}))
            _require(0 < size <= 768 and size % 3 == 0)
            palette = size // 3
            _require(color != 3 or palette <= 1 << depth)
        elif tag == b'tRNS':
            _require((color == 3 and 0 < size <= palette) or size == {0: 2, 2: 6}.get(color))
        elif tag == b'bKGD':
            _require(size == {0: 2, 2: 6, 3: 1, 4: 2, 6: 6}[color])
            _require(color != 3 or body[0] < palette)
        elif tag == b'pHYs':
            _require(size == 9 and body[8] <= 1)
        else:
            _require(not palette)
            if tag == b'cHRM':
                _require(size == 32)
            elif tag == b'gAMA':
                _require(size == 4 and any(body))
            elif tag == b'sRGB':
                _require(size == 1 and body[0] <= 3)
            elif tag == b'sBIT':
                _require(size == (3 if color == 3 else _CHANNELS[color]))
                _require(all(0 < n <= (8 if color == 3 else depth) for n in body))
    raise ValueError('PNG chunk limit')


def validate_png(data):
    """Raise ValueError for unsupported structures, corruption, or incomplete coverage."""
    try:
        _validate(data)
    except (struct.error, zlib.error, IndexError) as exc:
        raise ValueError('incomplete PNG inspection') from exc
