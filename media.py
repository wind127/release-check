"""Bounded, read-only metadata checks. Extracted strings are for local scanning ONLY."""

import re
import struct
from xml.parsers import expat
import zlib
from strict_png import validate_png


MEDIA_RULES = {
    "media_exif": ("review", "图片含 EXIF", "设备、时间和缩略图等字段可能保留原拍摄信息。"),
    "media_xmp": ("review", "图片含 XMP", "扩展元数据可能保留作者、编辑记录或文档标识。"),
    "media_iptc": ("review", "图片含编辑元数据", "JPEG 的 APP13 数据段可能包含摄影署名或地点。"),
    "media_author": ("review", "图片署名字段", "发现作者或设备所有者字段，需核对署名是否公开。"),
    "media_gps": ("review", "图片定位字段", "存在定位标签或 GPS 目录指针，未验证是否含有效坐标。"),
    "media_unknown": ("gap", "未支持的图片格式", "当前仅解析 PNG、JPEG 和 WebP 的常见元数据。"),
    "media_partial": ("gap", "图片元数据未查全", "结构异常、附加数据、未支持的字段或超限导致检查不完整。"),
    "office_author": ("review", "Office 署名字段", "文档属性含创建者或最后编辑者信息。"),
    "office_comments": ("review", "Office 批注或人员表", "发现批注或协作者相关部件，可能保留内部沟通和身份。"),
    "office_partial": ("gap", "文档属性未查全", "核心属性 XML 超限、格式异常或含文档类型声明。"),
}

_CAP = 1 << 20  # Metadata only, not pixel payloads.
_PNG = b"\x89PNG\r\n\x1a\n"
_OTHER = (".gif", ".bmp", ".tif", ".tiff", ".ico", ".heic", ".heif", ".avif",
          ".jxl", ".psd", ".dng", ".jfif", ".jpg", ".jpeg", ".png", ".webp", ".apng")
_COMMENTS = re.compile(r"(?:^|/)(?:word|xl|ppt)/(?:comments[^/]*|commentauthors|authors|people|"
                       r"(?:comments|threadedcomments|persons|authors)/[^/]+)\.xml$")


def _require(ok):
    if not ok:
        raise ValueError()


def _office(path, data):
    if _COMMENTS.search(path):
        return ["office_comments"]
    if path != "docprops/core.xml" and not path.endswith("/docprops/core.xml"):
        return []
    # Stream XML without expanding namespaces or retaining a tree. Reject DTDs and
    # choose the Unicode codec here, never by looking up a codec from the file.
    author = found = False

    def start(tag, _attrs):
        nonlocal author
        author = tag.rsplit(":", 1)[-1].lower() in ("creator", "lastmodifiedby")

    def chars(value):
        nonlocal found
        if author and value.strip():
            found = True

    try:
        _require(len(data) <= _CAP)
        codec = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        source = data.decode(codec)
        _require("<!DOCTYPE" not in source and "\0" not in source)
        parser = expat.ParserCreate()
        parser.StartElementHandler = start
        parser.EndElementHandler = lambda _: start("", None)
        parser.CharacterDataHandler = chars
        parser.Parse(source, True)
    except (expat.ExpatError, UnicodeError, ValueError):
        return ["office_partial"]
    return ["office_author"] if found else []


def _text(raw):
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin1")


def _exif(raw, codes, add):
    """Read common TIFF IFDs, never render embedded images or enter maker-specific blocks."""
    codes.add("media_exif")
    raw = raw.removeprefix(b"Exif\0\0")
    _require(raw[:4] in (b"II*\0", b"MM\0*"))
    endian = "<" if raw[:2] == b"II" else ">"

    def read(fmt, offset):
        return struct.unpack_from(endian + fmt, raw, offset)

    pending = [read("I", 4)[0]]
    seen = set()
    entries = 0
    _require(pending[0])
    while pending:
        offset = pending.pop()
        if not offset:
            continue
        _require(offset >= 8 and offset not in seen and len(seen) < 32)
        seen.add(offset)
        count, = read("H", offset)
        entries += count
        _require(entries <= 4096)
        for i in range(count):
            pos = offset + 2 + 12 * i
            tag, kind, n, pointer = read("HHII", pos)
            if tag in (0x8825, 0x8769, 0xA005):
                if tag == 0x8825:
                    codes.add("media_gps")
                pending.append(pointer)
                continue
            if tag in (315, 0xA430, 0x9C9D):
                codes.add("media_author")
            if kind == 2 or tag in (0x9286, 0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F):
                start = pos + 8 if n <= 4 else pointer
                _require(start + n <= len(raw))
                value = raw[start:start+n]
                if tag == 0x9286 and value.startswith(b"UNICODE\0"):
                    text = value[8:].decode("utf-16-le" if endian == "<" else "utf-16-be", "replace")
                elif 0x9C9B <= tag <= 0x9C9F:
                    text = value.decode("utf-16-le", "replace")
                else:
                    text = _text(value.removeprefix(b"ASCII\0\0\0"))
                add(text.rstrip("\0"))
        pending.append(read("I", offset + 2 + count * 12)[0])


def _png_text(kind, raw, limit):
    key, raw = raw.split(b"\0", 1)
    _require(1 <= len(key) <= 79)
    extra = b""
    if kind == b"iTXt":
        _require(raw[:2] in (b"\0\0", b"\1\0"))
        compressed = raw[0]
        language, label, raw = raw[2:].split(b"\0", 2)
        extra = language + b"\n" + label
    else:
        compressed = kind == b"zTXt"
        if compressed:
            _require(raw.startswith(b"\0"))
            raw = raw[1:]
    if compressed:
        inflater = zlib.decompressobj()
        raw = inflater.decompress(raw, limit + 1)
        _require(inflater.eof and not inflater.unused_data and len(raw) <= limit)
    return _text((extra + b"\n" if extra else b"") + key + b"=" + raw)


def _segments(data, kind):
    """Yield metadata slices. Bound the number of blocks even for tiny/empty chunks."""
    pos = {"png": 8, "jpeg": 2, "webp": 12}[kind]
    has_image = False
    if kind == "webp":
        _require(int.from_bytes(data[4:8], "little") + 8 == len(data) and len(data) > 12)
    for index in range(65536):
        if kind == "jpeg":
            _require(data[pos] == 255)
            while data[pos] == 255:
                pos += 1
            marker = data[pos]
            pos += 1
            if marker == 0xD9:
                _require(has_image and pos == len(data))
                return
            if marker == 1 or 0xD0 <= marker <= 0xD7:
                continue
            size, = struct.unpack_from(">H", data, pos)
            _require(size >= 2 and pos + size <= len(data))
            if marker in (0xE1, 0xED, 0xFE):
                raw = data[pos+2:pos+size]
                if marker == 0xE1:
                    tag = b"EXIF" if raw.startswith(b"Exif\0\0") else b"APP1"
                else:
                    tag = b"IPTC" if marker == 0xED else b"COM"
                yield tag, raw
            pos += size
            if marker == 0xDA:  # Stuffed bytes and restart markers are part of the scan.
                has_image = True
                match = re.compile(rb"\xff[^\xff\x00\xd0-\xd7]").search(data, pos)
                _require(match)
                pos = match.start()
            continue
        if kind == "webp":
            if pos == len(data):
                _require(has_image)
                return
            tag, size = struct.unpack_from("<4sI", data, pos)
            if tag in (b"VP8 ", b"VP8L", b"ANMF") and size:
                has_image = True
            end = pos + 8 + size
            _require(end <= len(data))
            if tag in (b"EXIF", b"XMP "):
                _require(size <= _CAP)
                yield tag, data[pos+8:end]
            pos = end + size % 2
            continue
        size, tag = struct.unpack_from(">I4s", data, pos)
        if tag == b"IDAT" and size:
            has_image = True
        end = pos + 8 + size
        _require(end + 4 <= len(data) and (index or (tag == b"IHDR" and size == 13)))
        if tag in (b"tEXt", b"zTXt", b"iTXt", b"eXIf"):
            _require(size <= _CAP)
            yield tag, data[pos+8:end]
        _require(zlib.crc32(memoryview(data)[pos+4:end]) == struct.unpack_from(">I", data, end)[0])
        pos = end + 4
        if tag == b"IEND":
            _require(has_image and not size and pos == len(data))
            return
    raise ValueError()


def inspect_media(name: str, data: bytes) -> tuple[bool, list[str], list[str]]:
    path = name.replace("\\", "/").lower()
    if data.startswith(_PNG):
        kind = "png"
    elif data.startswith(b"\xff\xd8"):
        kind = "jpeg"
    elif data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        kind = "webp"
    elif path.endswith(_OTHER) or data.startswith((b"GIF87a", b"GIF89a", b"II*\0", b"MM\0*")):
        return True, ["media_unknown"], []
    else:
        return False, _office(path, data), []
    codes, texts = set(), []
    budget = _CAP

    def add(text):
        nonlocal budget
        budget -= len(text)
        _require(budget >= 0 and len(texts) < 1024)
        if re.search(r"(?i)\b(?:gps(?:latitude|longitude|position)|geotag)\b", text):
            codes.add("media_gps")
        if re.search(r"(?i)\b(?:author|artist|dc:creator|cameraownername)\b", text):
            codes.add("media_author")
        if "XML:com.adobe.xmp" in text or "x:xmpmeta" in text:
            codes.add("media_xmp")
        texts.append(text)

    try:
        total = 0
        for count, (tag, raw) in enumerate(_segments(data, kind)):
            total += len(raw)
            _require(count < 1024 and total <= _CAP)
            if tag in (b"EXIF", b"eXIf"):
                _exif(raw, codes, add)
            elif tag in (b"tEXt", b"zTXt", b"iTXt"):
                add(_png_text(tag, raw, budget))
            else:
                if tag == b"IPTC":
                    codes.update(("media_iptc", "media_partial"))
                if tag == b"XMP " or (tag == b"APP1" and raw.startswith(b"http://ns.adobe.com/x")):
                    codes.add("media_xmp")
                elif tag == b"APP1":
                    codes.add("media_partial")
                add(_text(raw))
        if kind == "png":
            validate_png(data)
    except (ValueError, IndexError, struct.error, zlib.error):
        codes.add("media_partial")
    return True, sorted(codes), texts
