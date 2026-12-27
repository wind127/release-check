"""Strict, bounded parsing for icon inspection. Never assume an empty OCR result is safe."""
from hashlib import sha256
from io import BytesIO
import struct
import zlib
from gif_lzw import validate_lzw

PNG = b'\x89PNG\r\n\x1a\n'


def require(ok):
    if not ok:
        raise ValueError('incomplete media inspection')


def png_dimensions(raw):
    require(raw.startswith(PNG) and raw[8:16] == b'\0\0\0\rIHDR')
    return struct.unpack_from('>II', raw, 16)


def unpack_ico(raw):
    """Only complete 32-bit PNG directories. Reject unexplained bytes and nesting."""
    reserved, kind, count = struct.unpack_from('<HHH', raw)
    require(reserved == 0 and kind == 1 and 1 <= count <= 64 and len(raw) <= 12 << 20)
    pos = 6 + 16 * count
    frames = []
    for i in range(count):
        w, h, colors, zero, planes, depth, size, start = struct.unpack_from('<BBBBHHII', raw, 6 + 16*i)
        require(not colors and not zero and planes in (0, 1) and depth == 32)
        require(start == pos and 0 < size <= len(raw) - pos)
        frame = raw[pos:pos + size]
        require(png_dimensions(frame) == (w or 256, h or 256))
        check_icon_png(frame)
        frames.append(frame)
        pos += size
    require(pos == len(raw))
    return frames


def check_icon_png(raw):
    """Limit visual sign-off to small RGBA PNGs with no ancillary/private chunks."""
    w, h = png_dimensions(raw)
    require(0 < w <= 1024 and 0 < h <= 1024 and len(raw) <= 8 << 20)
    require(raw[24:29] == b'\x08\x06\0\0\0')
    pos = 8
    chunks = []
    for i in range(2048):
        n, kind = struct.unpack_from('>I4s', raw, pos)
        end = pos + n + 8
        require(end+4 <= len(raw))
        require(zlib.crc32(raw[pos+4:end]) == struct.unpack_from('>I', raw, end)[0])
        if not i:
            require(kind == b'IHDR' and n == 13)
        elif kind == b'IDAT':
            chunks.append(raw[pos+8:end])
        else:
            require(kind == b'IEND' and n == 0 and end+4 == len(raw))
            break
        pos = end+4
    else:
        raise ValueError('PNG size limit')
    expected = h * (w * 4 + 1)
    dec = zlib.decompressobj()
    decoded = dec.decompress(b''.join(chunks), expected + 1)
    require(len(decoded) == expected and dec.eof and not dec.unused_data and not dec.unconsumed_tail)
    require(all(b <= 4 for b in decoded[::1 + w * 4]))


def check_gif(raw):
    """Single static GIF, bounded tables, no trailing data. Return every comment."""
    require(raw[:6] in (b'GIF87a', b'GIF89a') and len(raw) < 8 << 20)
    width, height, flags = struct.unpack_from('<HHB', raw, 6)
    require(1 <= width <= 2048 and 1 <= height <= 2048)
    def palette(f):
        return (6 << (f & 7)) if f & 128 else 0
    pos = 13 + palette(flags)
    comments = []
    frames = total = 0
    for _ in range(1024):
        tag = raw[pos]
        pos += 1
        if tag == 0x3b:
            require(frames == 1 and pos == len(raw))
            from PIL import Image
            with Image.open(BytesIO(raw), formats=['GIF']) as im:
                require(im.n_frames == 1 and im.size == (width, height))
                im.load()
            return comments
        if tag == 0x2c:
            x, y, w, h, f = struct.unpack_from('<HHHHB', raw, pos)
            require(not frames and 0 < w <= width-x and 0 < h <= height-y)
            pos += 9 + palette(f)
            min_bits = raw[pos]
            colors = (palette(f) or palette(flags)) // 3
            require(2 <= raw[pos] <= 8)
            pos += 1
            frames += 1
            comment = False
        else:
            require(tag == 0x21 and raw[pos] in (0xf9, 0xfe))
            comment = raw[pos] == 0xfe
            pos += 1
            if not comment:
                require(raw[pos] == 4 and raw[pos+5] == 0)
                pos += 6
                continue
        text = bytearray()
        while raw[pos]:
            size = raw[pos]
            pos += 1
            require(pos + size < len(raw))
            if comment:
                total += size
                require(total <= 65536)
            text.extend(raw[pos:pos+size])
            pos += size
        pos += 1
        if not comment:
            validate_lzw(bytes(text), min_bits, w, h, colors)
        elif text:
            comments.append(text.decode('ascii'))
    raise ValueError('GIF limit')


def visual_digest(raw):
    """Replay pixel decoding and QR detection for each reviewed frame, including hidden RGB."""
    import cv2
    import numpy as np
    from PIL import Image
    if raw.startswith(PNG):
        check_icon_png(raw)
    else:
        check_gif(raw)
    with Image.open(BytesIO(raw), formats=['PNG','GIF']) as im:
        require(im.n_frames == 1)
        rgba = np.asarray(im.convert('RGBA'), dtype=np.uint8)
    rgb = rgba[:, :, :3].astype(np.uint16)
    alpha = rgba[:, :, 3:].astype(np.uint16)
    qr = cv2.QRCodeDetector()
    possible = False
    for view in (rgb, rgb*alpha//255, (rgb*alpha + 255*(255-alpha))//255):
        mono = cv2.cvtColor(view.astype(np.uint8), cv2.COLOR_RGB2GRAY)
        if min(mono.shape) < 200:
            factor = min(8, max(2, 200//min(mono.shape)))
            mono = cv2.resize(mono, None, fx=factor, fy=factor, interpolation=cv2.INTER_NEAREST)
        detected = qr.detect(mono)[0] or qr.detectMulti(mono)[0]
        if detected:
            possible = True
            require(not qr.detectAndDecode(mono)[0] and not any(qr.detectAndDecodeMulti(mono)[1]))
    return sha256(rgba.tobytes()).hexdigest(), possible
