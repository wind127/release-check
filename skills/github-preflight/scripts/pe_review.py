"""Bounded, offline PE inspection. Never load an image or unmarshal its code."""
import re
from struct import error as StructError, unpack_from
import zlib

MIB = 1024 * 1024
_MAX_INPUT = 128 * MIB
_MAX_TEXT = 16 * MIB
_MAX_MEMBERS = 1024
_MAX_EXPANDED = 128 * MIB
_COOKIE = b'MEI\x0c\x0b\x0a\x0b\x0e'
_STRINGS = (
    (re.compile(rb'[\x20-\x7e]{4,}'), 'ascii'),
    (re.compile(rb'(?:[\x20-\x7e]\0){4,8192}'), 'utf-16-le'),
    (re.compile(rb'(?:\0[\x20-\x7e]){4,8192}'), 'utf-16-be'),
)
_DRIVE = re.compile(rb"""[A-Za-z](?:\0:\0|:(?=[\\/%"'])|%3[aA]|\\(?:x3[aA]|u003[aA]))""")
_JOIN = re.compile(r"""["']\s*(?:[+,]\s*)?["']""")
_SEPARATORS = re.compile(r'(?i)(?:%|\\x|\\u00)(3a|5c|2f)')
_EMBEDDED = ((b'PK\x03\x04', 'zip'), (b'PK\x05\x06', 'zip'), (b'\x1f\x8b\x08', 'gz'),
             (b'\x89PNG\r\n\x1a\n', 'png'), (b'\xff\xd8\xff', 'jpg'),
             (b'GIF8', 'gif'), (b'MZ', 'exe'), (b'7z\xbc\xaf\x27\x1c', '7z'),
             (b'Rar!\x1a\x07', 'rar'))


def _require(condition):
    if not condition:
        raise ValueError


def _slice(data, offset, length):
    _require(0 <= offset <= offset + length <= len(data))
    return data[offset:offset + length]


class _Inspection:
    def __init__(self):
        self.texts = []
        self.members = []
        self.concerns = set()
        self.chars = self.expanded = 0

    def charge_text(self, count):
        self.chars += count
        if self.chars > _MAX_TEXT:
            raise OverflowError

    def text(self, value):
        self.charge_text(1 + len(value))
        self.texts.append(value)

    def paths(self, data):
        # Printable byte runs alone stop at a Unicode username. Re-read short
        # windows at any alignment and join common split/escaped path forms.
        for count, anchor in enumerate(_DRIVE.finditer(data)):
            if count >= 65536:
                raise OverflowError
            index = anchor.start()
            encoding = 'utf-16-le' if data[index + 1] == 0 else 'utf-8'
            raw = data[index:index + 1024]
            value = raw.decode(encoding, 'replace')
            value = _JOIN.sub('', value.partition('\0')[0])
            value = _SEPARATORS.sub(lambda m: chr(int(m[1], 16)), value)
            if len(value) >= 4 and value[2] in '\\/' and value[2:4] != '//':
                self.text(value.replace('\\\\', '\\'))

    def strings(self, data):
        # Always inspect the entire image, including padding, certificates and overlays.
        self.paths(data)
        for pattern, encoding in _STRINGS:
            chunk = []
            for match in pattern.finditer(data):
                width = 1 if encoding == 'ascii' else 2
                self.charge_text(1 + (match.end() - match.start()) // width)
                chunk.append(match.group().decode(encoding))
                if len(chunk) >= 4096:
                    self.texts.append('\n'.join(chunk))
                    chunk.clear()
            if chunk:
                self.texts.append('\n'.join(chunk))

    def charge_bytes(self, count):
        self.expanded += count
        if count > 64 * MIB or self.expanded > _MAX_EXPANDED:
            raise OverflowError

    def member(self, payload, suffix):
        self.charge_bytes(len(payload))
        if len(self.members) >= _MAX_MEMBERS:
            raise OverflowError
        self.members.append((f'embedded-{len(self.members)}.{suffix}', payload))

    def embedded(self, payload):
        for magic, suffix in _EMBEDDED:
            if payload.startswith(magic):
                self.member(payload, suffix)
                return True
        return False

    def section_archives(self, data, end):
        # Some bundlers link a complete ZIP into a read-only data section.
        # A standalone PK marker also occurs in ordinary compression code.
        pos = 0
        for _ in range(_MAX_MEMBERS):
            begin = data.find(b'PK\x03\x04', pos, end)
            if begin == -1:
                return
            eocd = data.find(b'PK\x05\x06', begin + 4, end)
            if eocd == -1:
                return
            comment = unpack_from('<H', data, eocd + 20)[0]
            pos = eocd + 22 + comment
            _require(pos <= end)
            if pos - begin > 64 * MIB:
                raise OverflowError
            payload = data[begin:pos]
            if not any(existing == payload for _, existing in self.members):
                self.member(payload, 'zip')
        raise OverflowError

    def blocks(self):
        # Bound the number of temporary files created by the downstream scan.
        chunk, chars = [], 0
        for text in self.texts:
            if chunk and chars + len(text) >= MIB:
                yield '\n'.join(chunk)
                chunk, chars = [], 0
            chunk.append(text)
            chars += len(text) + 1
        if chunk:
            yield '\n'.join(chunk)

    def debug(self, data, table, rva):
        _require(len(table) % 28 == 0 and len(table) <= 28 * 256)
        for pos in range(0, len(table), 28):
            kind, size, addr, off = unpack_from('<IIII', table, pos + 12)
            if not size:
                continue
            if addr:
                _require(rva(addr, size) == off)
            self.charge_bytes(size)
            record = _slice(data, off, size)
            if kind == 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
                start = {b'RSDS': 24, b'NB10': 16}.get(record[:4])
                if start is None:
                    self.concerns.add('pe-debug')
                    continue
                if len(record) > 64 * 1024:
                    raise OverflowError
                path, end, _ = record[start:].partition(b'\0')
                _require(path and end)
                self.text(path.decode('utf-8', 'replace'))
            elif kind == 17:  # compressed, embedded portable PDB
                _require(record[:4] == b'MPDB')
                length = unpack_from('<I', record, 4)[0]
                body = self.inflate(record[8:], length, -15)
                self.strings(body)
                self.concerns.add('pe-portable-pdb')

    def resources(self, data, table, rva):
        stack = [(0, None, 0)]
        seen = set()
        remaining = 4096
        while stack:
            offset, kind, depth = stack.pop()
            _require(depth <= 3 and offset not in seen)
            seen.add(offset)
            named, numeric = unpack_from('<HH', table, offset + 12)
            remaining -= named + numeric
            if remaining < 0:
                raise OverflowError
            for idx in range(named + numeric):
                ident, entry = unpack_from('<II', table, offset + 16 + 8 * idx)
                if ident & 0x80000000:
                    name = ident & 0x7fffffff
                    length = unpack_from('<H', table, name)[0]
                    _require(length <= 4096)
                    self.text(_slice(table, name + 2, length * 2).decode('utf-16-le'))
                resource = ident if depth == 0 else kind
                if entry & 0x80000000:
                    stack.append((entry & 0x7fffffff, resource, depth + 1))
                    continue
                addr, size, _, _ = unpack_from('<IIII', table, entry)
                if not size:
                    continue
                # Multiple resource records may alias the same large range.
                self.charge_bytes(size)
                raw = _slice(data, rva(addr, size), size)
                if self.embedded(raw):
                    continue
                if resource in (1, 2, 3):
                    # DIB icons and cursors need a real image review.
                    self.concerns.add('pe-image')
                elif resource in (23, 24):
                    self.member(raw, 'html' if resource == 23 else 'xml')
                elif resource not in (4, 5, 6, 9, 11, 12, 14, 16):
                    if b'\0' not in raw and raw.isascii():
                        self.member(raw, 'txt')
                    else:
                        self.concerns.add('pe-resource')

    def inflate(self, compressed, size, bits=15):
        if size > 64 * MIB or self.expanded + size > _MAX_EXPANDED:
            raise OverflowError
        decoder = zlib.decompressobj(bits)
        body = decoder.decompress(compressed, size + 1)
        _require(decoder.eof and not decoder.unused_data and len(body) == size)
        self.expanded += size
        return body

    def carchive(self, blob):
        # Modern PyInstaller CArchive. TOC names, stored files and deflated
        # contents are data only. Never use marshal.loads() on PYZ or PYC.
        end = len(blob) - 88
        magic, size, toc, length = unpack_from('!8sIII', blob, end)
        _require(magic == _COOKIE and size == len(blob) and toc + length == end and length)
        pos, count, cursor = toc, 0, 0
        while pos < end:
            count += 1
            if count > _MAX_MEMBERS:
                raise OverflowError
            row, off, stored, plain, flag, kind = unpack_from('!IIIIBc', blob, pos)
            _require(18 < row <= 8192 and pos + row <= end and flag in (0, 1))
            _require(off == cursor and off + stored <= toc and (flag or stored == plain))
            self.text(blob[pos + 18:pos + row].rstrip(b'\0').decode('utf-8'))
            raw = blob[off:off + stored]
            if flag:
                raw = self.inflate(raw, plain)
            if raw and not self.embedded(raw):
                if kind in (b's', b'm', b'M'):
                    self.strings(raw)
                elif kind == b'x' and b'\0' not in raw:
                    self.member(raw, 'txt')
                else:
                    self.strings(raw)
                    self.concerns.add('pe-package')
            cursor += stored
            pos += row
        _require(cursor == toc)

    def overlay(self, blob):
        if not blob or not blob.strip(b'\0'):
            return
        if len(blob) >= 88 and blob[-88:-80] == _COOKIE:
            self.carchive(blob)
        elif not self.embedded(blob):
            self.concerns.add('pe-package' if _COOKIE in blob else 'pe-overlay')

    def inspect(self, data):
        _require(data.startswith(b'MZ'))
        pe = unpack_from('<I', data, 60)[0]
        _require(pe >= 64 and data[pe:pe + 4] == b'PE\0\0')
        machine, n, _, _, _, size, flags = unpack_from('<HHIIIHH', data, pe + 4)
        _require(machine and 1 <= n <= 96 and flags & 2)
        opt = _slice(data, pe + 24, size)
        magic = unpack_from('<H', opt)[0]
        _require(magic in (0x10b, 0x20b))
        start = 96 if magic == 0x10b else 112
        count = unpack_from('<I', opt, start - 4)[0]
        _require(count <= 16 and start + count * 8 <= size)
        headers = unpack_from('<I', opt, 60)[0]
        first = pe + 24 + size
        _require(first + 40 * n <= headers <= len(data))
        sections = []
        end = headers
        for idx in range(n):
            pos = first + idx * 40
            _, addr, length, offset = unpack_from('<IIII', data, pos + 8)
            if data[pos:pos + 8].upper().startswith((b'UPX', b'.ASPACK', b'.VMP')):
                self.concerns.add('pe-packed')
            if length:
                _require(headers <= offset and offset + length <= len(data))
                _require(all(offset + length <= lo or offset >= lo + span
                             for _, lo, span in sections))
                sections.append((addr, offset, length))
                end = max(end, offset + length)
        _require(sections)

        def rva(address, length):
            matches = [base + address - addr for addr, base, span in sections
                       if addr <= address and address + length <= addr + span]
            _require(len(matches) == 1)
            return matches[0]

        def directory(idx):
            return unpack_from('<II', opt, start + idx * 8) if idx < count else (0, 0)

        for idx, handler in ((2, self.resources), (6, self.debug)):
            address, length = directory(idx)
            if address or length:
                _require(address and length and length <= 32 * MIB)
                handler(data, _slice(data, rva(address, length), length), rva)

        self.section_archives(data, end)
        cert, length = directory(4)  # security directory uses a file offset
        if cert or length:
            _require(cert >= end and cert % 8 == 0 and 8 <= length <= 8 * MIB)
            certificates = _slice(data, cert, length)
            pos = 0
            while pos < length:
                size, revision, kind = unpack_from('<IHH', certificates, pos)
                _require(size >= 8 and revision in (0x100, 0x200) and kind == 2)
                pos += (size + 7) & ~7
            _require(pos == length)
            self.overlay(data[end:cert])
            end = cert + length
        self.overlay(data[end:])


def binary_strings(data: bytes):
    """Inspect readable fragments without treating an opaque binary as understood."""
    review = _Inspection()
    review.strings(data)
    return review.blocks()


def inspect_pe(data: bytes) -> tuple[list[str], list[tuple[str, bytes]], set[str]]:
    """Return sensitive in-memory text, members for rescanning and safe review codes."""
    if len(data) > _MAX_INPUT:
        return [], [], {'pe-limit'}
    review = _Inspection()
    try:
        review.strings(data)
        review.inspect(data)
    except OverflowError:
        review.concerns.add('pe-limit')
    except (StructError, ValueError, zlib.error):
        review.concerns.add('pe-structure')
    return list(review.blocks()), review.members, review.concerns
