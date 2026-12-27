"""Bounded local ISO BMFF review. No URLs, external tracks or media execution."""
from collections import Counter
from io import BytesIO
import re
import struct

from pe_review import binary_strings

_MIB = 1 << 20
_MAX_INPUT = 128 * _MIB
_MAX_FRAMES = 12000
_MAX_PIXELS = 4096 * 2160
_MAX_TOTAL = 4_000_000_000
_MAX_SECONDS = 300
_CONTAINERS = {b'moov', b'trak', b'mdia', b'minf', b'dinf', b'stbl', b'edts',
               b'udta', b'moof', b'traf', b'mvex', b'mfra', b'tref'}
_TOP = {b'ftyp', b'moov', b'mdat', b'free', b'wide', b'skip', b'styp', b'sidx', b'moof', b'mfra'}
_GEOTAG = re.compile(r'(?i)(?:location|GPS(?:Latitude|Longitude)|\xa9xyz|ISO6709)')


class _Gap(Exception):
    pass


def _require(ok, reason='motion-structure'):
    if not ok:
        raise _Gap(reason)


def _no_io(*args):
    raise _Gap('motion-external')


def _layout(raw, issues):
    """Check extents and references before the demuxer sees any user data."""
    boxes = tracks = movies = 0
    media = []

    def visit(pos, end, depth):
        nonlocal boxes, tracks, movies
        while pos < end:
            boxes += 1
            _require(depth <= 12 and boxes <= 50000, 'motion-limit')
            _require(end - pos >= 8)
            length, kind = struct.unpack_from('>I4s', raw, pos)
            start = pos + 8
            if length == 1:
                _require(start + 8 <= end)
                length, = struct.unpack_from('>Q', raw, start)
                start += 8
            elif not length:
                length = end - pos
            stop = pos + length
            _require(start <= stop <= end)
            if not depth and kind not in _TOP:
                issues.add('motion-metadata')
            if kind == b'moov':
                movies += 1
                _require(not depth and movies == 1)
            if kind == b'trak':
                tracks += 1
                _require(tracks <= 8, 'motion-limit')
            if kind in _CONTAINERS:
                visit(start, stop, depth + 1)
            elif kind == b'mdat':
                _require(not depth)
                if start < stop:
                    media.append((start, stop))
            elif kind == b'dref':
                # A single, self-contained entry suffices for ordinary exports.
                _require(stop - start == 20 and raw[start:stop] ==
                         bytes(7) + b'\x01\0\0\0\x0curl \0\0\0\x01', 'motion-external')
            elif kind in (b'cmov', b'rmra', b'rmda', b'rdrf', b'alis', b'url ', b'urn '):
                raise _Gap('motion-external')
            elif kind in (b'uuid', b'pssh', b'XMP_', b'xml ', b'bxml', b'idat', b'covr'):
                issues.add('motion-metadata')
            elif kind in (b'free', b'wide', b'skip') and any(memoryview(raw)[start:stop]):
                issues.add('motion-metadata')
            elif kind in (b'\xa9xyz', b'loci'):
                issues.add('motion-location')
            elif kind == b'meta':
                # ISO FullBox or QuickTime's original box without version/flags.
                if raw[start:start+4] == bytes(4):
                    start += 4
                _require(start < stop)
                visit(start, stop, depth + 1)
            elif kind == b'ilst':
                visit(start, stop, depth + 1)
            pos = stop

    visit(0, len(raw), 0)
    _require(movies == 1 and tracks and media)
    _require(len(raw) - sum(end - start for start, end in media) <= 16 * _MIB, 'motion-limit')
    return tracks, media


def _covered(media, packets):
    """Every byte of every mdat must belong to exactly one demuxed packet."""
    covered = []
    for start, end in sorted(packets):
        if covered and start == covered[-1][1]:
            covered[-1] = (covered[-1][0], end)
        else:
            covered.append((start, end))
    _require(covered == media)


def _subtitle(stream, data, emit, issues):
    if stream.codec_context.name == 'mov_text' and len(data) >= 2:
        size = int.from_bytes(data[:2], 'big')
        if size + 2 != len(data):
            issues.add('motion-track')
        data = data[2:2 + size]
    else:
        issues.add('motion-track')
    if data.startswith((b'\xfe\xff', b'\xff\xfe')):
        emit(data.decode('utf-16'))
    else:
        emit(data.decode('utf-8'))



def _readable(raw, media, emit):
    """Scan regular tags fully. Don't interpret random 4-byte codec fragments as paths."""
    start = 0
    for begin, end in media:
        for block in binary_strings(raw[start:begin]):
            emit(block)
        # The compressed payload contains codec strings and unregistered SEI.
        # Scan printable runs as well as home paths crossing Unicode boundaries.
        for block in binary_strings(raw[begin:end]):
            parts = re.split(r'[\x00-\x1f\x7f-\x9f\ufffd]', block)
            values = [v for v in parts if len(v) >= 12 or
                      (len(v) >= 6 and ('@' in v or re.search(
                          r'(?i)(?:users|home|workspace)[\\/]', v)))]
            if values:
                emit('\n'.join(values))
        start = end
    for block in binary_strings(raw[start:]):
        emit(block)


def _decode(raw, frame, emit, issues, av, np, tracks, media):
    options = {'protocol_whitelist': 'none', 'enable_drefs': '0', 'use_absolute_path': '0',
               'ignore_editlist': '1', 'err_detect': 'explode', 'max_pixels': str(_MAX_PIXELS),
               'threads': '1'}
    total = pixels = audio = 0
    seen = Counter()
    packets = []

    def tags(mapping):
        for key, value in mapping.items():
            emit(key + '=' + value)
            if value and _GEOTAG.search(key):
                issues.add('motion-location')

    # Ignore timeline cuts so material hidden by an edit list is also checked.
    with av.open(BytesIO(raw), 'r', format='mov', options=options, io_open=_no_io) as movie:
        tags(movie.metadata)
        _require(0 < len(movie.streams) <= 8 and movie.streams.video, 'motion-track')
        if len(movie.streams) != tracks:
            issues.add('motion-track')
        _require(movie.duration is not None and 0 < movie.duration <= av.time_base * _MAX_SECONDS,
                 'motion-limit')
        for chapter in movie.chapters():
            tags(chapter['metadata'])
        for stream in movie.streams:
            tags(stream.metadata)
            if stream.type == 'video':
                _require(0 < stream.width * stream.height <= _MAX_PIXELS and
                         max(stream.width, stream.height) <= 4096 and
                         stream.frames <= _MAX_FRAMES, 'motion-limit')
                if stream.disposition & stream.disposition.attached_pic:
                    issues.add('motion-track')
            elif stream.type == 'audio':
                _require(0 < stream.rate <= 192000 and 0 < stream.channels <= 8, 'motion-limit')
            elif stream.type != 'subtitle':
                issues.add('motion-track')
        for packet in movie.demux():
            stream = packet.stream
            if packet.size:
                _require(len(packets) < 100000 and packet.size <= 32 * _MIB, 'motion-limit')
                _require(packet.pos is not None and packet.pos >= 0 and not packet.is_corrupt)
                packets.append((packet.pos, packet.pos + packet.size))
            if stream.type == 'subtitle':
                if packet.size:
                    _subtitle(stream, bytes(packet), emit, issues)
                    seen[stream.index] += 1
                continue
            if stream.type not in ('video', 'audio'):
                continue
            for item in packet.decode():
                _require(not item.is_corrupt)
                seen[stream.index] += 1
                if stream.type == 'audio':
                    audio += item.samples * len(item.layout.channels)
                    _require(audio <= _MAX_SECONDS * 192000 * 8, 'motion-limit')
                    samples = item.to_ndarray()
                    if np.any(samples != (128 if samples.dtype == np.uint8 else 0)):
                        issues.add('motion-audio')
                    continue
                total += 1
                pixels += item.width * item.height
                _require(total <= _MAX_FRAMES and pixels <= _MAX_TOTAL and
                         item.width * item.height <= _MAX_PIXELS and
                         max(item.width, item.height) <= 4096, 'motion-limit')
                for side in item.side_data:
                    if side.type.name in ('A53_CC', 'S12M_TIMECODE'):
                        issues.add('motion-track')
                frame(item.to_ndarray(format='rgb24'))
        for stream in movie.streams:
            if not seen[stream.index]:
                issues.add('motion-track')
            if stream.type == 'video' and stream.frames:
                _require(stream.frames == seen[stream.index])
        _require(total)
        _covered(media, packets)


def inspect_mp4(raw: bytes, frame, text) -> set[str]:
    """Emit RGB24 frames in display order and ephemeral strings. Return only gap codes."""
    issues = set()
    callback_error = None
    budget = 0

    def forward(fn, value):
        nonlocal callback_error
        try:
            fn(value)
        except Exception as error:
            callback_error = error
            raise

    def emit(value):
        nonlocal budget
        if not value:
            return
        budget += len(value)
        _require(budget <= 24 * _MIB, 'motion-limit')
        forward(text, value)

    if len(raw) > _MAX_INPUT:
        return {'motion-limit'}
    try:
        # Include readable fragments from padding, custom tags, codec user data,
        # undeclared tracks and trailing content even if the container is invalid.
        try:
            tracks, media = _layout(raw, issues)
        except _Gap as gap:
            issues.add(gap.args[0])
            _readable(raw, [(0, len(raw))], emit)
            return issues
        _readable(raw, media, emit)
        import av
        import numpy as np
        _decode(raw, lambda rgb: forward(frame, rgb), emit, issues, av, np, tracks, media)
    except Exception as error:
        if callback_error is not None:
            raise callback_error
        if isinstance(error, _Gap):
            issues.add(error.args[0])
        elif isinstance(error, (ImportError, ModuleNotFoundError)):
            issues.add('motion-unavailable')
        elif isinstance(error, (MemoryError, OverflowError)):
            issues.add('motion-limit')
        else:
            issues.add('motion-decoder')
    return issues
