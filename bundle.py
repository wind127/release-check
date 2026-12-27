"""Read the objects actually shipped in a standalone Git bundle, in memory.

Git format references: gitformat-bundle and gitformat-pack. This is not a
checkout, a reachability proof, or a replacement for git fsck.
"""
import hashlib
import io
import struct
import zlib
from collections import defaultdict

MiB = 1024 * 1024
TYPES = {1: 'commit', 2: 'tree', 3: 'blob', 4: 'tag'}


def require(ok):
    if not ok:
        raise ValueError('Unsupported, oversized or damaged bundle')


def _byte(stream):
    return stream.read(1)[0]


def _number(stream, bits=7):
    x = _byte(stream)
    size = x & ((1 << bits) - 1)
    while x & 128:
        require(bits < 35)
        x = _byte(stream)
        size |= (x & 127) << bits
        bits += 7
    return size


def _delta(original, instructions, budget):
    src = io.BytesIO(instructions)
    require(_number(src) == len(original))
    size = _number(src)
    require(size <= min(32 * MiB, budget))
    out = bytearray()
    while src.tell() < len(instructions):
        op = _byte(src)
        if op & 128:
            offset = sum(_byte(src) << (8 * i) for i in range(4) if op & (1 << i))
            length = sum(_byte(src) << (8 * i) for i in range(3) if op & (16 << i)) or 65536
            require(offset + length <= len(original))
            out.extend(original[offset:offset + length])
        else:
            require(op > 0 and src.tell() + op <= len(instructions))
            out.extend(src.read(op))
        require(len(out) <= size)
    require(len(out) == size)
    return bytes(out)


def _inflate(stream, size):
    inflater = zlib.decompressobj()
    data = bytearray()
    while not inflater.eof:
        chunk = stream.read(32768)
        require(chunk)
        data.extend(inflater.decompress(chunk, size + 1 - len(data)))
        require(len(data) <= size)
    stream.seek(-len(inflater.unused_data), 1)
    require(len(data) == size)
    return bytes(data)


def read_bundle(raw):
    """Return (header, objects, child_oid -> file names); keys are hex IDs."""
    header, separator, pack = raw.partition(b'\n\n')
    require(separator and len(header) < MiB)
    lines = header.splitlines()
    require(lines[0] in (b'# v2 git bundle', b'# v3 git bundle'))
    algorithm = 'sha1'
    heads = []
    for line in lines[1:]:
        if line in (b'@object-format=sha1', b'@object-format=sha256'):
            algorithm = line.split(b'=')[1].decode('ascii')
        else:
            require(not line.startswith((b'-', b'@')) and b' ' in line)
            heads.append(line.split(b' ', 1)[0].decode('ascii'))
    width = hashlib.new(algorithm).digest_size
    require(heads and hashlib.new(algorithm, pack[:-width]).digest() == pack[-width:])
    stream = io.BytesIO(pack)
    magic, version, count = struct.unpack('>4sII', stream.read(12))
    require(magic == b'PACK' and version in (2, 3) and 0 < count <= 20000)
    resolved = {}
    by_offset = {}
    children = defaultdict(list)
    budget = 192 * MiB
    for _ in range(count):
        pos = stream.tell()
        kind = (_byte(stream) >> 4) & 7
        stream.seek(pos)
        size = _number(stream, 4)
        require(size <= min(budget, 32 * MiB))
        budget -= size
        base = None
        if kind == 6:
            x = _byte(stream)
            back = x & 127
            while x & 128:
                require(back < pos)
                x = _byte(stream)
                back = ((back + 1) << 7) | (x & 127)
            require(0 < back <= pos)
            base = pos - back
        elif kind == 7:
            base = stream.read(width).hex()
        else:
            require(kind in TYPES)
        data = _inflate(stream, size)
        if base is not None and base not in by_offset and base not in resolved:
            children[base].append((pos, data))
            continue
        if base is not None:
            kind, original = resolved[by_offset.get(base, base)]
            data = _delta(original, data, budget)
            budget -= len(data)
        else:
            kind = TYPES[kind]
        stack = [(pos, data)]
        while stack:
            offset, body = stack.pop()
            prefix = f'{kind} {len(body)}\0'.encode()
            oid = hashlib.new(algorithm, prefix + body).hexdigest()
            require(oid not in resolved)
            resolved[oid] = kind, body
            by_offset[offset] = oid
            for ref in (oid, offset):
                for nxt, delta in children.pop(ref, []):
                    final = _delta(body, delta, budget)
                    budget -= len(final)
                    stack.append((nxt, final))
    require(stream.tell() == len(pack) - width and not children)
    require(len(resolved) == count and all(oid in resolved for oid in heads))
    names = defaultdict(set)
    for kind, body in resolved.values():
        if kind != 'tree':
            continue
        pos = 0
        while pos < len(body):
            space = body.index(b' ', pos)
            end = body.index(b'\x00', space)
            name = body[space + 1:end]
            mode = body[pos:space]
            pos = end + 1 + width
            require(name and pos <= len(body))
            if mode != b'160000':
                child = body[end + 1:pos].hex()
                require(child in resolved)
                names[child].add(name)
    return header, resolved, names
