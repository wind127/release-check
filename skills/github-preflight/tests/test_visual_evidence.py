"""Offline visual evidence regression tests. No user records or real OCR jobs.

Run under python -I -B -X utf8. In scripts/ or tests/ the skill is resolved
relative to this file. Else set GITHUB_PREFLIGHT_SKILL to its absolute path.
"""
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile, ZipInfo
import zlib

from PIL import Image
import cv2

ROOT = Path(os.environ.get('GITHUB_PREFLIGHT_SKILL', Path(__file__).resolve().parents[1]))
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'engine')]
import scanner
import icon_frames as frames
import evidence
import winocr


def chunk(name, body):
    return struct.pack('>I', len(body)) + name + body + struct.pack('>I', zlib.crc32(name + body))


def png(size=32, pixel=b'\x12\x34\x56\xff', ancillary=b'', data=None):
    header = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)
    if data is None:
        # Use a two-color image for OCR and approval tests. A proven single
        # color requires no OCR, even if no review record is available.
        rows = (b'\0' + pixel * size) * size
        if pixel == b'\x12\x34\x56\xff':
            rows = rows[:-4] + b'\x13\x34\x56\xff'
        data = zlib.compress(rows)
    return (frames.PNG + chunk(b'IHDR', header) + ancillary +
            chunk(b'IDAT', data) + chunk(b'IEND', b''))


def ico(*parts):
    directory = struct.pack('<HHH', 0, 1, len(parts))
    pos = 6 + 16 * len(parts)
    for part in parts:
        w, h = struct.unpack_from('>II', part, 16)
        directory += struct.pack('<BBBBHHII', w % 256, h % 256, 0, 0, 1, 32, len(part), pos)
        pos += len(part)
    return directory + b''.join(parts)


def gif(comment=b'', animated=False):
    stream = BytesIO()
    more = [Image.new('RGB', (32, 32), 'white')] if animated else []
    Image.new('RGB', (32, 32), 'black').save(
        stream, 'GIF', save_all=True, comment=comment, append_images=more)
    return stream.getvalue()


def archive(name, raw):
    stream = BytesIO()
    with ZipFile(stream, 'w') as pack:
        pack.writestr(ZipInfo(name), raw)
    return stream.getvalue()


def inspect(files, *, approved=(), ocr=None, enabled=True, asset=False, collect=False):
    """Exercise the real object/slot bindings, media decoders and final gate status."""
    with tempfile.TemporaryDirectory() as folder, \
         patch.object(scanner, 'SKILL', Path(folder)), \
         patch.object(scanner, 'PrivacyRules') as unrelated, \
         patch.object(scanner.checks, 'run_gitleaks', return_value=[]), \
         patch.object(winocr, 'recognize') as recognize:
        unrelated.return_value.check.return_value = []
        gate = scanner.Gate({}, set(), folder)
        gate.engine.ocr = enabled
        gate.evidence.visual = {r['id']: r for r in approved}
        for name, raw in files:
            gate.file(name, raw, artifact=asset)
        if collect:
            return [evidence.image_record(loc, gate.engine.images[key])
                    for key, locations in gate.engine.media_locations.items() for loc in locations]
        if ocr is None:
            recognize.side_effect = lambda images: [''] * len(images)
        elif isinstance(ocr, BaseException):
            recognize.side_effect = ocr
        else:
            recognize.return_value = ocr
        report = gate.finish()
        report['ocr_input'] = recognize.call_args.args[0] if recognize.called else []
        return report


class VisualEvidence(unittest.TestCase):
    def blocked(self, files, code=None, **opts):
        result = inspect(files, **opts)
        if code in ('media_author', 'private_ip'):
            self.assertEqual(result['result'], 'BLOCK')
        elif code in ('ocr_off', 'ocr_empty', 'media_partial'):
            self.assertEqual(result['result'], 'REVIEW')
        else:
            self.assertIn(result['result'], ('BLOCK', 'REVIEW'))
        if code:
            self.assertIn(code, {issue['code'] for issue in result['issues']})
        return result

    def test_uniform_frame_still_checks_metadata(self):
        color = b'\x25\x25\x25\0'
        report = inspect([('icon.png', png(pixel=color))], enabled=False)
        self.assertEqual(report['result'], 'PASS')
        self.assertEqual(report['notes']['uniform_png'], 1)
        self.assertEqual(report['ocr_input'], [])
        marked = png(pixel=color, ancillary=chunk(b'tEXt', b'Author\0demo'))
        self.blocked([('marked.png', marked)], 'media_author', ocr=['read'])

    def test_ico_all_frames_and_sizes(self):
        images = [png(n) for n in (16, 32, 64, 256)]
        raw = ico(*images)
        self.assertEqual(frames.unpack_ico(raw), images)
        files = [('icons/sample.ico', raw)]
        records = inspect(files, collect=True)
        self.assertEqual(len(records), len(images))
        self.assertEqual([r['sha256'] for r in records], [sha256(i).hexdigest() for i in images])
        self.assertEqual(len({r['location'] for r in records}), len(images))
        valid = inspect(files, approved=records)
        self.assertEqual(valid['result'], 'PASS')
        self.assertEqual(valid['ocr_input'], images)
        self.assertEqual(valid['notes']['verified_visual'], len(images))
        for i in range(len(records)):
            with self.subTest(omitted=i):
                self.blocked(files, 'ocr_empty', approved=records[:i] + records[i+1:])

    def test_duplicate_frames_deduplicate_ocr_only(self):
        raw = png()
        files = [('sample.ico', ico(raw, raw))]
        records = inspect(files, collect=True)
        self.assertEqual(len(records), 2)
        self.assertNotEqual(records[0]['id'], records[1]['id'])
        result = self.blocked(files, 'ocr_empty', approved=records[:1])
        self.assertEqual(result['ocr_input'], [raw])
        self.assertEqual(inspect(files, approved=records)['result'], 'PASS')

    def test_ico_directory_damage_and_partial_payloads(self):
        good = ico(png(16), png(32))
        offset = 6 + 16 + 12
        broken = {
            'truncated': good[:-1], 'trailing': good + b'X',
            'overlap': good[:offset] + struct.pack('<I', 38) + good[offset+4:],
            'gap': good[:18] + struct.pack('<I', 39) + good[22:],
            'wrong width': good[:22] + b'\x21' + good[23:],
            'depth': good[:12] + b'\x18' + good[13:],
            'excess frames': good[:4] + struct.pack('<H', 65) + good[6:],
            'inner trailing': ico(png(16), png(32) + b'X'),
            'corrupt final frame': ico(png(16), png(32, data=b'broken')),
            'metadata': ico(png(16), png(32, ancillary=chunk(b'tEXt', b'Author\0test'))),
        }
        for kind, data in broken.items():
            with self.subTest(kind=kind):
                with self.assertRaises((ValueError, struct.error, zlib.error)):
                    frames.unpack_ico(data)
                self.blocked([('sample.ico', data)], ocr=['words'] * 2)

    def test_png_validation_before_visual_approval(self):
        raw = png()
        rows = (b'\0' + b'\xff' * 128) * 32
        variants = [raw[:-1], raw + b'junk', raw[:-1] + bytes([raw[-1] ^ 1]),
                    png(data=zlib.compress(rows) + b'junk'),
                    png(data=zlib.compress(rows + b'X')),
                    png(data=zlib.compress(b'\x05' + rows[1:])),
                    png(ancillary=chunk(b'tEXt', b'Author\0demo')),
                    png(ancillary=chunk(b'acTL', struct.pack('>II', 2, 0)))]
        for index, damaged in enumerate(variants):
            with self.subTest(index=index):
                with self.assertRaises((ValueError, struct.error, zlib.error)):
                    frames.visual_digest(damaged)
                self.blocked([('sample.png', damaged)])

    def test_png_author_metadata_survives_nonempty_ocr(self):
        raw = png(ancillary=chunk(b'tEXt', b'Author\0demo'))
        self.blocked([('sample.png', raw)], 'media_author', ocr=['text'])

    def test_png_damage_cannot_be_cleared_by_nonempty_ocr(self):
        stream = zlib.compress((b'\0' + bytes(128)) * 32)
        for name, raw in (
            ('trailing', png(data=stream + b'extra')),
            ('concatenated', png(data=stream + stream)),
            ('corrupt', png(data=b'bad zlib')),
            ('animated', png(ancillary=chunk(b'acTL', struct.pack('>II', 2, 0)))),
            ('private', png(ancillary=chunk(b'vpAg', b'unparsed'))),
        ):
            with self.subTest(name=name):
                self.blocked([('photo.png', raw)], 'media_partial', ocr=['recognized'])

    def test_gif_single_frame_comment_and_damage(self):
        raw = gif()
        files = [('photo.gif', raw)]
        reviews = inspect(files, collect=True)
        self.assertEqual(inspect(files, approved=reviews)['result'], 'PASS')
        for damaged in (raw[:-1], raw + b'X', gif(animated=True)):
            with self.subTest(size=len(damaged)):
                self.blocked([('photo.gif', damaged)], 'media_partial', ocr=['text'])
        marker = '.'.join(('10', '27', '31', '43')).encode()
        noted = [('photo.gif', gif(comment=marker))]
        self.blocked(noted, 'private_ip', approved=inspect(noted, collect=True))

    def test_ocr_error_disabled_and_empty_have_distinct_outcomes(self):
        files = [('photo.png', png())]
        reviews = inspect(files, collect=True)
        for bad in (OSError('unavailable'), [None], []):
            with self.subTest(result=repr(bad)):
                report = self.blocked(files, 'ocr_off', approved=reviews, ocr=bad)
                self.assertNotIn('verified_visual', report['notes'])
        self.blocked(files, 'ocr_off', approved=reviews, enabled=False)
        for blank in ('', ' \t\n'):
            self.blocked(files, 'ocr_empty', ocr=[blank])
            ok = inspect(files, approved=reviews, ocr=[blank])
            self.assertEqual(ok['result'], 'PASS')
            self.assertEqual(ok['notes']['verified_visual'], 1)
        marker = '.'.join(('10', '27', '31', '43'))
        self.blocked(files, 'private_ip', approved=reviews, ocr=[marker])

    def test_partial_ocr_failures_do_not_reuse_other_frame(self):
        files = [('icons.ico', ico(png(16), png(32)))]
        reviews = inspect(files, collect=True)
        for texts in ([''], ['', None], [None, '']):
            with self.subTest(texts=texts):
                self.blocked(files, 'ocr_off', approved=reviews, ocr=texts)

    def test_object_identity_path_and_content(self):
        pic = png()
        files = [('left/pic.png', pic)]
        reviews = inspect(files, collect=True)
        self.blocked([('right/pic.png', pic)], 'ocr_empty', approved=reviews)
        self.blocked([('left/pic.png', png(16))], 'ocr_empty', approved=reviews)
        self.blocked(files, 'ocr_empty', approved=reviews, asset=True)
        self.blocked(files + [('right/pic.png', pic)], 'ocr_empty', approved=reviews)
        approved = inspect(files, approved=reviews)
        self.assertNotEqual(approved['scope'], inspect(files)['scope'])

    def test_member_rename_or_sibling_frame_change_invalidates_binding(self):
        raw = ico(png(16), png(32))
        files = [('pack.zip', archive('left/icon.ico', raw))]
        reviews = inspect(files, collect=True)
        self.assertEqual(inspect(files, approved=reviews)['result'], 'PASS')
        for other in (archive('right/icon.ico', raw), archive('left/icon.ico', ico(png(16), png(64)))):
            report = self.blocked([('pack.zip', other)], 'ocr_empty', approved=reviews)
            self.assertNotIn('verified_visual', report['notes'])

    def test_tampering_and_decoder_errors_invalidate_approval(self):
        raw = png()
        files = [('sample.png', raw)]
        record, = inspect(files, collect=True)
        for field in ('id', 'rgba', 'sha256', 'object_key', 'location', 'category', 'inspected', 'version'):
            with self.subTest(field=field):
                self.blocked(files, 'ocr_empty', approved=[dict(record, **{field: 'changed'})])
        with patch.object(evidence, 'visual_digest', side_effect=RuntimeError('decoder failed')):
            self.blocked(files, 'ocr_empty', approved=[record])
        with self.assertRaises(ValueError):
            evidence.image_record(({'_key': 'sample'}, 'slot', sha256(raw).hexdigest(), False), png(16))

    def test_transparent_rgb_and_qr_checks(self):
        raw = png(pixel=b'\x25\x25\x25\0')
        self.assertNotEqual(frames.visual_digest(raw)[0], frames.visual_digest(png(pixel=b'\x26\x26\x26\0'))[0])
        qr = Mock()
        qr.detect.return_value = qr.detectMulti.return_value = (False, None)
        with patch.object(cv2, 'QRCodeDetector', return_value=qr):
            digest, possible = frames.visual_digest(raw)
            self.assertEqual(digest, sha256(b'\x25\x25\x25\0' * 1024).hexdigest())
            self.assertFalse(possible)
            self.assertEqual({int(a.args[0][0, 0]) for a in qr.detect.call_args_list}, {0, 37, 255})
            qr.detectMulti.return_value = (True, None)
            qr.detectAndDecode.return_value = ('', None, None)
            qr.detectAndDecodeMulti.return_value = (True, ('fixture',), None, None)
            with self.assertRaises(ValueError):
                frames.visual_digest(raw)


if __name__ == '__main__':
    unittest.main(verbosity=2)
