"""Bounded, in-memory archive traversal. No extraction, link resolution or I/O."""
from __future__ import annotations

import bz2
import io
import lzma
import stat
import struct
import tarfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass
from typing import Iterator

MIB = 1 << 20
MAX_INPUT, MAX_MEMBER, MAX_TOTAL = 128 * MIB, 64 * MIB, 256 * MIB
MAX_ENTRIES, MAX_DEPTH = 12_000, 6
MAX_META = 64 * 1024
ISSUES = {
    "ARCHIVE_LIMIT": ("gap", "压缩包达到检查上限", "部分内容超过大小、数量或嵌套深度限制。"),
    "ARCHIVE_CORRUPT": ("gap", "压缩包解析不完整", "包结构、成员长度或校验值异常，部分内容未读到。"),
    "ARCHIVE_ENCRYPTED": ("gap", "加密成员", "未读取加密成员的正文。"),
    "ARCHIVE_UNSUPPORTED": ("gap", "格式暂不支持", "容器或成员的压缩方式不在检查范围内。"),
    "ARCHIVE_TRAILING": ("gap", "容器外还有数据", "头部、尾部或拼接数据未作为普通文件检查。"),
    "ARCHIVE_SPECIAL": ("gap", "链接或特殊文件", "未跟随链接，也未读取特殊文件的目标内容。"),
    "ARCHIVE_PATH": ("review", "可疑成员路径", "成员名含上级路径、绝对路径、控制字符或特殊分隔符。"),
    "ARCHIVE_DUPLICATE": ("review", "同名成员", "包内多个路径在常见解压环境中可能相互覆盖。"),
    "ARCHIVE_OWNER": ("review", "归档用户名或组名", "TAR 成员的所有者或组名可能标识打包账号或团队。"),
}
_SYSTEM_NAMES = {"", "root", "staff", "nobody", "wheel", "users", "unknown",
                 "nogroup", "daemon", "bin", "sys", "system", "administrators"}
_ZIP = (".zip", ".whl", ".jar", ".war", ".apk", ".aab", ".vsix", ".epub", ".pyz",
        ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp")
_TAR = (".tar", ".tgz", ".tar.gz", ".tbz", ".tbz2", ".tar.bz2", ".txz", ".tar.xz")
_ERRORS = (OSError, EOFError, ValueError, OverflowError, IndexError, KeyError,
           struct.error, zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error)
Chain = tuple[str, ...]
Events = Iterator[tuple[Chain, str, bytes]]


class _Limit(Exception):
    pass


@dataclass
class _Budget:
    count: int = 0
    total: int = 0

    def claim(self, size: int) -> None:
        self.total += size
        if self.total > MAX_TOTAL:
            raise _Limit

    def member(self, name: str) -> None:
        self.count += 1
        if self.count > MAX_ENTRIES or len(name) > 4096:
            raise _Limit


def _names(path: Chain, seen: set[str]) -> Events:
    name = path[-1].replace("\\", "/")
    parts = name.split("/")
    if (not name or name.startswith("/") or ":" in name or ".." in parts
            or any(ord(c) < 32 or c in "\u202d\u202e" for c in name)):
        yield path, "issue:ARCHIVE_PATH", b""
    key = "/".join(p.rstrip(" .") for p in parts if p not in ("", "."))
    key = unicodedata.normalize("NFC", key.casefold())
    if key in seen:
        yield path, "issue:ARCHIVE_DUPLICATE", b""
    seen.add(key)


def _numeric_extra(tag: int, body: bytes) -> bool:
    """A timestamp or size field is only routine when its actual layout agrees."""
    size = len(body)
    if tag == 0x5455:  # central records may store just mtime
        return (size in (1, 5, 9, 13) and body[0] <= 7 and
                (size == 1 + 4 * body[0].bit_count() or (size == 5 and body[0] & 1)))
    if tag == 0x000A:  # reserved word + NTFS dates
        return size == 32 and body.startswith(bytes(4) + b'\x01\0\x18\0')
    if tag == 0x7875:  # Unix UID and GID, variable length
        if size < 5 or body[0] != 1 or body[1] not in (1, 2, 4, 8):
            return False
        pos = 2 + body[1]
        return pos < size and body[pos] in (1, 2, 4, 8) and size == pos + 1 + body[pos]
    return size in {0x0001: (8, 12, 16, 20, 24, 28), 0x5855: (8, 12), 0x7855: (0, 4)}.get(tag, ())


def _extra(path: Chain, blob: bytes) -> Events:
    """Expose text-bearing and vendor fields, skipping size/time/UID records."""
    pos = 0
    while pos + 4 <= len(blob):
        tag, size = struct.unpack_from("<HH", blob, pos)
        pos += 4
        if pos + size > len(blob):
            yield path, "issue:ARCHIVE_CORRUPT", b""
            return
        body = blob[pos:pos+size]
        pos += size
        if tag in (0x0001, 0x000A, 0x5455, 0x5855, 0x7855, 0x7875):
            if _numeric_extra(tag, body):
                continue
            yield path, "issue:ARCHIVE_CORRUPT", b""
        if tag in (0x7075, 0x6375):  # Unicode path/comment, prefixed with version and CRC.
            body = body[5:]
        if body.strip(b"\0"):
            yield path, "meta", body
    if blob[pos:].strip(b"\0"):
        yield path, "issue:ARCHIVE_CORRUPT", b""


def _zip(path: Chain, data: bytes, budget: _Budget) -> Events:
    # Bound the central directory before ZipFile constructs a ZipInfo for each record.
    if data.count(b"PK\x01\x02") > MAX_ENTRIES:
        raise _Limit
    seen = set()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if z.comment:
            yield path, "meta", z.comment
        if (not data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x06\x06"))
                or data[-22-len(z.comment):][:4] != b"PK\x05\x06"):
            yield path, "issue:ARCHIVE_TRAILING", b""
        for info in z.infolist():
            name = info.orig_filename
            budget.member(name)
            child = path + (name,)
            yield from _names(child, seen)
            if info.comment:
                yield child, "meta", info.comment
            yield from _extra(child, info.extra)
            if info.flag_bits & 1:
                yield child, "issue:ARCHIVE_ENCRYPTED", b""
                continue
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
                yield child, "issue:ARCHIVE_UNSUPPORTED", b""
                continue
            if info.file_size > MAX_MEMBER or info.compress_size > MAX_MEMBER + MIB:
                yield child, "issue:ARCHIVE_LIMIT", b""
                continue
            budget.claim(info.file_size)
            try:
                # Opening checks local vs central file names and unsupported flags.
                # Decode directly so a false declared size cannot silently truncate data.
                with z.open(info):
                    off = info.header_offset
                    n, extra = struct.unpack_from("<HH", data, off + 26)
                    start = off + 30 + n + extra
                    local_extra = data[start-extra:start]
                    if local_extra != info.extra:
                        yield from _extra(child, local_extra)
                    raw = data[start:start+info.compress_size]
                    if len(raw) != info.compress_size:
                        raise ValueError
                    if info.compress_type != zipfile.ZIP_STORED:
                        decoder = (zlib.decompressobj(-15) if info.compress_type == zipfile.ZIP_DEFLATED
                                   else bz2.BZ2Decompressor())
                        raw = decoder.decompress(raw, info.file_size + 1)
                        if not decoder.eof or decoder.unused_data:
                            raise ValueError
                    if len(raw) != info.file_size or zlib.crc32(raw) != info.CRC:
                        raise ValueError
            except NotImplementedError:
                yield child, "issue:ARCHIVE_UNSUPPORTED", b""
                continue
            except _ERRORS:
                yield child, "issue:ARCHIVE_CORRUPT", b""
                continue
            mode = stat.S_IFMT(info.external_attr >> 16)
            if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                yield child, "issue:ARCHIVE_SPECIAL", b""
                if stat.S_ISLNK(mode) and raw:
                    yield child, "meta", raw
            elif info.is_dir() or mode == stat.S_IFDIR:
                yield child, "dir", b""
                if raw:
                    yield child, "issue:ARCHIVE_TRAILING", b""
            else:
                yield from _visit(child, raw, budget)


def _pax(buf: bytes) -> dict[bytes, bytes]:
    """Parse length-delimited POSIX records without expanding sparse files."""
    fields = {}
    pos = 0
    while pos < len(buf):
        split = buf.index(b" ", pos, pos + 10)
        end = pos + int(buf[pos:split])
        if end <= split + 2 or end > len(buf) or buf[end-1] != 10:
            raise ValueError
        key, value = buf[split+1:end-1].split(b"=", 1)
        fields[key] = value
        pos = end
    return fields


def _tar(path: Chain, data: bytes, budget: _Budget) -> Events:
    # Read physical headers ourselves. Never let a link, sparse map or long chain
    # of PAX headers trigger implicit expansion or recursive lookups in tarfile.
    seen, global_fields, local = set(), {}, {}
    offset = 0
    while offset + 512 <= len(data):
        header = data[offset:offset+512]
        offset += 512
        if not header.strip(b"\0"):
            if local or len(data) < offset + 512:
                raise ValueError
            if any(memoryview(data)[offset:]):
                yield path, "issue:ARCHIVE_TRAILING", b""
            return
        item = tarfile.TarInfo.frombuf(header, "utf-8", "replace")
        ext = item.type in (b"x", b"X", b"g", b"L", b"K")
        fields = {} if ext else global_fields | local
        size = int(fields.get(b"size", item.size))
        name = fields[b"path"].decode("utf-8", "replace") if b"path" in fields else item.name
        budget.member(name)
        if size < 0 or offset + size > len(data):
            raise ValueError
        start = offset
        offset += (size + 511) // 512 * 512
        if ext:
            if size > MAX_META:
                raise _Limit
            raw = data[start:start+size]
            yield path, "meta", raw.rstrip(b"\0")
            if item.type in (b"L", b"K"):
                local[b"path" if item.type == b"L" else b"linkpath"] = raw.rstrip(b"\0")
            else:
                (global_fields if item.type == b"g" else local).update(_pax(raw))
            if len(global_fields) + len(local) > 512:
                raise _Limit
            continue
        local = {}
        child = path + (name,)
        yield from _names(child, seen)
        if item.uname or item.gname:
            yield child, "meta", (item.uname + "\n" + item.gname).encode()
        # Both the raw header and PAX overrides can disclose account names.
        owners = (item.uname, item.gname, fields.get(b"uname", b"").decode("utf-8", "replace"),
                  fields.get(b"gname", b"").decode("utf-8", "replace"))
        if any(owner.strip().casefold() not in _SYSTEM_NAMES for owner in owners):
            yield child, "issue:ARCHIVE_OWNER", b""
        if item.type == b"S" or any(k.startswith(b"GNU.sparse") for k in fields):
            yield child, "issue:ARCHIVE_UNSUPPORTED", b""
            return
        if item.isdir() and not size:
            yield child, "dir", b""
        elif not item.isreg():
            yield child, "issue:ARCHIVE_SPECIAL", b""
            if item.linkname:
                yield child, "meta", item.linkname.encode()
        elif size > MAX_MEMBER:
            yield child, "issue:ARCHIVE_LIMIT", b""
        else:
            budget.claim(size)
            yield from _visit(child, data[start:start+size], budget)
    raise ValueError  # no end-of-archive marker


def _gzip_meta(data: bytes) -> bytes:
    flags = data[3]
    pos = 10
    if flags & 4:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    for bit in (8, 16):
        if flags & bit:
            pos = data.index(b"\0", pos, pos + MAX_META) + 1
    return data[10:pos].replace(b"\0", b"\n")


def _compressed(path: Chain, data: bytes, budget: _Budget, method: str) -> Events:
    if method == "gz":
        meta = _gzip_meta(data)
        if meta:
            yield path, "meta", meta
        decoder = zlib.decompressobj(31)
    elif method == "bz2":
        decoder = bz2.BZ2Decompressor()
    else:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * MIB)
    cap = min(MAX_MEMBER, MAX_TOTAL - budget.total)
    buf = decoder.decompress(data, cap + 1)
    if len(buf) > cap:
        yield path, "issue:ARCHIVE_LIMIT", b""
        return
    if not decoder.eof:
        raise ValueError
    if decoder.unused_data:
        yield path, "issue:ARCHIVE_TRAILING", b""
    budget.claim(len(buf))
    if path[-1].lower().endswith(_TAR) or buf[257:263] in (b"ustar ", b"ustar\0"):
        yield from _tar(path, buf, budget)
    else:
        name = path[-1].replace("\\", "/").split("/")[-1]
        name = name.rpartition(".")[0] or "payload"
        budget.member(name)
        yield from _visit(path + (name,), buf, budget)


def _visit(path: Chain, data: bytes, budget: _Budget) -> Events:
    name = path[-1].lower()
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x06\x06")):
        kind = "zip"
    elif data.startswith(b"\x1f\x8b"):
        kind = "gz"
    elif data.startswith(b"BZh"):
        kind = "bz2"
    elif data.startswith(b"\xfd7zXZ\0"):
        kind = "xz"
    elif data[257:263] in (b"ustar ", b"ustar\0"):
        kind = "tar"
    elif data.startswith((b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd")):
        kind = "other"
    elif name.endswith(_ZIP):
        kind = "zip"
    elif name.endswith(_TAR):
        kind = "tar"
    elif name.endswith((".7z", ".rar", ".zst", ".zstd", ".lzma", ".cab", ".iso")):
        kind = "other"
    elif name.endswith((".gz", ".bz2", ".xz")):
        kind = "broken"
    else:
        yield path, "file", data
        return
    yield path, "archive", data
    if len(path) > MAX_DEPTH:
        yield path, "issue:ARCHIVE_LIMIT", b""
        return
    try:
        if kind == "zip":
            yield from _zip(path, data, budget)
        elif kind == "tar":
            yield from _tar(path, data, budget)
        elif kind == "other":
            yield path, "issue:ARCHIVE_UNSUPPORTED", b""
        elif kind == "broken":
            yield path, "issue:ARCHIVE_CORRUPT", b""
        else:
            yield from _compressed(path, data, budget, kind)
    except (NotImplementedError, zipfile.LargeZipFile):
        yield path, "issue:ARCHIVE_UNSUPPORTED", b""
    except _ERRORS:
        yield path, "issue:ARCHIVE_CORRUPT", b""


def walk(name: str, data: bytes) -> Events:
    """Yield (path chain, event, payload) in archive order. Paths are untrusted."""
    try:
        if len(data) > MAX_INPUT:
            raise _Limit
        yield from _visit((name,), data, _Budget())
    except _Limit:
        yield (name,), "issue:ARCHIVE_LIMIT", b""
