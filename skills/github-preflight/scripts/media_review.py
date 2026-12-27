"""Narrow offline evidence for visual checks. Never suppress source or metadata findings."""
from io import StringIO
import re
import struct
from xml.etree import ElementTree
import zlib


_NS = 'http://www.w3.org/2000/svg'
_SHAPES = {
    'svg': {'width', 'height', 'viewBox', 'version'},
    'g': set(),
    'circle': {'cx', 'cy', 'r'},
    'ellipse': {'cx', 'cy', 'rx', 'ry'},
    'rect': {'x', 'y', 'width', 'height', 'rx', 'ry'},
    'line': {'x1', 'y1', 'x2', 'y2'},
    'polygon': {'points'},
    'polyline': {'points'},
    'path': {'d'},
}
_PAINT = r'(?:none|currentColor|black|white|red|green|blue|transparent|#(?:[a-fA-F0-9]{3,4}|[a-fA-F0-9]{6}|[a-fA-F0-9]{8}))'
_COMMON = {
    'fill': _PAINT, 'stroke': _PAINT,
    'stroke-linecap': 'butt|round|square',
    'stroke-linejoin': 'miter|round|bevel',
    'fill-rule': 'evenodd|nonzero',
    'stroke-width': None, 'opacity': None, 'fill-opacity': None, 'stroke-opacity': None,
}
_NUMBER = r'[+-]?(?:[0-9]{1,6}(?:\.[0-9]{0,6})?|\.[0-9]{1,6})(?:[Ee][+-]?[0-9]{1,2})?'
_DECL = re.compile(r'''^<\?xml\s+version=["']1\.0["'](?:\s+encoding=["'][Uu][Tt][Ff]-8["'])?\s*\?>''')


def simple_svg(raw: bytes) -> bool:
    """Recognize only short, static geometry. All visible text and references need review."""
    if not 0 < len(raw) <= 16 * 1024:
        return False
    try:
        xml = raw.decode('utf-8-sig')
        content = _DECL.sub('', xml, count=1)
        if any(token in content for token in ('<!', '<?', '&', '\x00')):
            return False
        tree = ElementTree.iterparse(StringIO(xml), events=('start-ns', 'start'))
        for event, item in tree:
            if event == 'start-ns' and item != ('', _NS):
                return False
    except (ValueError, ElementTree.ParseError):
        return False
    root = tree.root
    prefix = '{' + _NS + '}' if root.tag == '{' + _NS + '}svg' else ''
    if root.tag != prefix + 'svg':
        return False
    budget = 160
    for i, node in enumerate(root.iter()):
        name = node.tag.removeprefix(prefix)
        if (i >= 32 or name not in _SHAPES or (i and name == 'svg')
                or (node.text or '').strip() or (node.tail or '').strip()
                or (len(node) and name not in ('svg', 'g'))):
            return False
        for attr, value in node.items():
            if attr not in _COMMON and attr not in _SHAPES[name]:
                return False
            if attr in ('viewBox', 'd', 'points'):
                rest = re.sub(_NUMBER, '#', value)
                count = rest.count('#')
                budget -= count
                if (not count or budget < 0 or (attr == 'viewBox' and count != 4)
                        or '#' in value or not re.fullmatch(
                            r'[Mm][MmZzLlHhVvCcSsQqTtAa#,\s]*' if attr == 'd' else r'[#,\s]+', rest.strip())):
                    return False
            elif not re.fullmatch(_COMMON.get(attr) or _NUMBER + '(?:px|%)?', value):
                return False
    return True


def uniform_png(raw: bytes) -> bool:
    """Prove all channels identical across pixels, including RGB behind full transparency."""
    if not raw.startswith(b'\x89PNG\r\n\x1a\n') or len(raw) > 4 << 20:
        return False
    chunks = []
    pos = 8
    try:
        for index in range(1024):
            size, tag = struct.unpack_from('>I4s', raw, pos)
            end = pos + 8 + size
            if end + 4 > len(raw) or zlib.crc32(raw[pos+4:end]) != struct.unpack_from('>I', raw, end)[0]:
                return False
            data = raw[pos+8:end]
            pos = end + 4
            if not index:
                if tag != b'IHDR' or size != 13:
                    return False
                w, h, depth, color, compression, filt, interlace = struct.unpack('>IIBBBBB', data)
                channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(color)
                if (not channels or not 0 < w <= 2048 or not 0 < h <= 2048
                        or depth != 8 or compression or filt or interlace):
                    return False
            elif tag == b'IDAT':
                chunks.append(data)
            elif tag == b'IEND' and not size and pos == len(raw):
                break
            else:
                return False  # Including animation, text, palette and other ancillary chunks.
        else:
            return False
        stride = 1 + w * channels
        dec = zlib.decompressobj()
        rows = dec.decompress(b''.join(chunks), stride * h + 1)
        if len(rows) != stride * h or not dec.eof or dec.unused_data or dec.unconsumed_tail:
            return False
    except (struct.error, zlib.error):
        return False
    # For a flat image each of the five PNG filters has a unique expected residual.
    pixel = rows[1:1+channels]
    zero = bytes(channels)
    half = bytes((n + 1) // 2 for n in pixel)
    for y in range(h):
        start = y * stride
        method = rows[start]
        if method > 4:
            return False
        leftmost = (pixel, pixel, zero, half, zero)[method] if y else pixel
        other = (pixel, zero, zero, zero, zero)[method] if y else (pixel, zero, pixel, half, zero)[method]
        if rows[start+1:start+stride] != leftmost + other * (w - 1):
            return False
    return True
