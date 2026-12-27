"""Bounded, in-memory GIF animation inspection. No paths, reports or external decoders."""
from io import BytesIO
from struct import pack, unpack


_MAX_FILE = 64 << 20
_MAX_BLOCKS = 600_000
_MAX_METADATA = 1 << 20
_MAX_FRAMES = 1800
_MAX_PIXELS = 600_000_000


class _Invalid(Exception):
    pass


class _Limit(Exception):
    pass


class _Decoder(Exception):
    pass


def _require(condition):
    if not condition:
        raise _Invalid


class _Reader:
    def __init__(self, raw):
        self.raw = raw
        self.pos = self.blocks = self.metadata = 0

    def take(self, size):
        end = self.pos + size
        _require(end <= len(self.raw))
        result = self.raw[self.pos:end]
        self.pos = end
        return result

    def byte(self):
        return self.take(1)[0]

    def table(self, flags):
        return self.take(6 << (flags & 7)) if flags & 128 else b''

    def payload(self, metadata=False):
        result = bytearray()
        while True:
            self.blocks += 1
            if self.blocks > _MAX_BLOCKS:
                raise _Limit
            length = self.byte()
            if not length:
                return bytes(result)
            if metadata:
                self.metadata += length
                if self.metadata > _MAX_METADATA:
                    raise _Limit
            elif len(result) + length >= 8 << 20:
                raise _Limit
            result.extend(self.take(length))


def _strings(raw, text, issues):
    if not raw:
        return
    try:
        codec = 'utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig'
        decoded = raw.decode(codec)
    except UnicodeError:
        issues.add('motion-gif-metadata')
        decoded = raw.decode('latin1')
    if any(ord(c) < 32 and c not in '\n\r\t' for c in decoded):
        issues.add('motion-gif-metadata')
        text(decoded.replace('\0', ''))
        decoded = decoded.replace('\0', '\n')
    text(decoded)


def _parse(raw, text, issues, probe=False):
    if len(raw) > _MAX_FILE:
        raise _Limit
    reader = _Reader(raw)
    _require(reader.take(6) in (b'GIF87a', b'GIF89a'))
    width, height, flags, bg, _ = unpack('<HHBBB', reader.take(7))
    _require(width and height)
    if max(width, height) > 2048:
        raise _Limit
    colors = reader.table(flags)
    _require(not colors or bg * 3 < len(colors))
    background = tuple(colors[3 * bg:3 * bg + 3]) if colors else (0, 0, 0)
    frames = []
    control = None
    for _ in range(16384):
        marker = reader.byte()
        if marker == 0x3b:
            _require(frames and control is None and reader.pos == len(raw))
            return (width, height), background, frames
        if marker == 0x21:
            label = reader.byte()
            if label == 0xf9:  # Control affects only the next rendering block.
                _require(control is None and reader.byte() == 4)
                packed, _, index = unpack('<BHB', reader.take(4))
                _require(packed < 16 and not reader.byte())
                control = (packed >> 2, index if packed & 1 else None)
                continue
            if label == 0xff:
                _require(reader.byte() == 11)
                app = reader.take(11)
                data = reader.payload(True)
                if app in (b'NETSCAPE2.0', b'ANIMEXTS1.0') and len(data) == 3 and data[0] == 1:
                    continue
                _strings(app, text, issues)
                issues.add('motion-gif-extension')
            else:
                if label == 1:
                    _require(reader.byte() == 12)
                    reader.take(12)  # Plain text grid and palette indices.
                    control = None
                if label != 0xfe:
                    issues.add('motion-gif-extension')
                data = reader.payload(True)
            _strings(data, text, issues)
            continue
        _require(marker == 0x2c)
        if probe and frames:
            return (width, height), background, [None, None]
        if len(frames) >= _MAX_FRAMES or width * height * (len(frames) + 1) > _MAX_PIXELS:
            raise _Limit
        x, y, w, h, local = unpack('<HHHHB', reader.take(9))
        _require(0 < w <= width - x and 0 < h <= height - y and not local & 0x18)
        palette = reader.table(local) or colors
        disposal, trans = control or (0, None)
        control = None
        _require(palette and (trans is None or trans * 3 < len(palette)))
        start = reader.pos
        bits = reader.byte()
        data = reader.payload()
        if not probe:
            from gif_lzw import validate_lzw
            try:
                validate_lzw(data, bits, w, h, len(palette) // 3)
            except ValueError:
                raise _Invalid from None
        frames.append(((x, y, w, h), local, palette, start, reader.pos, disposal, trans))
    raise _Limit


def is_animated(raw: bytes) -> bool:
    """Only a confirmed single frame can return to the existing still-image scanner."""
    if raw[:6] not in (b'GIF87a', b'GIF89a'):
        return False
    try:
        return len(_parse(raw, lambda _: None, set(), probe=True)[2]) > 1
    except (_Invalid, _Limit):
        return True


def _views(raw, size, background, frames):
    # Decode each bounded rectangle independently. Apply its own GCE, even
    # when disposal is unspecified after a previous restore-to-previous.
    from PIL import Image
    import numpy as np
    clear = (0, 0, 0, 0)
    canvas = Image.new('RGBA', size, clear if frames[0][-1] is not None else (*background, 255))
    for (x, y, w, h), local, table, start, end, disposal, trans in frames:
        flags = 0x80 | ((len(table) // 3).bit_length() - 2)
        header = b'GIF89a' + pack('<HHBBB', w, h, flags, 0, 0) + table
        gce = b'' if trans is None else b'!\xf9\x04\x01\0\0' + bytes([trans, 0])
        desc = b',' + pack('<HHHHB', 0, 0, w, h, local & 0x40)
        stream = header + gce + desc + raw[start:end] + b';'
        with Image.open(BytesIO(stream), formats=['GIF']) as part:
            _require(part.size == (w, h))
            layer = part.convert('RGBA')
        box = (x, y, x + w, y + h)
        previous = canvas.crop(box) if disposal == 3 else None
        canvas.paste(layer, box, layer.getchannel('A'))
        if canvas.getextrema()[3][0] == 255:
            yield np.asarray(canvas.convert('RGB'), dtype=np.uint8)
        else:
            for color in ('black', 'white'):
                visual = Image.new('RGB', size, color)
                visual.paste(canvas, mask=canvas.getchannel('A'))
                yield np.asarray(visual, dtype=np.uint8)
        if disposal == 2:
            canvas.paste(clear if trans is not None else (*background, 255), box)
        elif disposal == 3:
            canvas.paste(previous, box)


def inspect_gif(raw: bytes, frame, text) -> set[str]:
    """Scan every display frame, including zero-delay frames. Never suppress callback failures."""
    issues = set()
    try:
        size, background, frames = _parse(raw, text, issues)
        views = _views(raw, size, background, frames)
        while True:
            try:
                rgb = next(views)
            except StopIteration:
                break
            except _Invalid:
                raise
            except Exception:
                raise _Decoder from None
            frame(rgb)
    except _Invalid:
        issues.add('motion-gif-invalid')
    except _Limit:
        issues.add('motion-gif-limit')
    except (_Decoder, ImportError):
        issues.add('motion-gif-decoder')
    return issues
